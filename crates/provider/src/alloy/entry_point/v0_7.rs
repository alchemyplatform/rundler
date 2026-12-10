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

use std::cell::OnceCell;

use alloy_contract::Error as ContractError;
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_provider::network::{AnyNetwork, TransactionBuilder7702};
use alloy_rpc_types_eth::{
    BlockId,
    state::{AccountOverride, StateOverride},
};
use alloy_sol_types::{ContractError as SolContractError, SolInterface, SolValue};
use alloy_transport::TransportError;
use anyhow::Context;
use rundler_contracts::{
    v0_7::{
        DepositInfo as DepositInfoV0_7, ENTRY_POINT_SIMULATIONS_V0_7_DEPLOYED_BYTECODE,
        GetEntryPointBalances, IAggregator,
        IEntryPoint::{
            FailedOp, FailedOpWithRevert, IEntryPointCalls, IEntryPointErrors, IEntryPointInstance,
            handleAggregatedOpsCall, handleOpsCall,
        },
        IEntryPointSimulations::{
            self, ExecutionResult as ExecutionResultV0_7, IEntryPointSimulationsInstance,
        },
        UserOpsPerAggregator as UserOpsPerAggregatorV0_7, ValidationResult as ValidationResultV0_7,
    },
    v0_8::ENTRY_POINT_SIMULATIONS_V0_8_DEPLOYED_BYTECODE,
    v0_9::ENTRY_POINT_SIMULATIONS_V0_9_DEPLOYED_BYTECODE,
};
use rundler_types::{
    EntryPointVersion, GasFees, UserOperation as _, UserOpsPerAggregator, ValidationOutput,
    ValidationRevert,
    authorization::Eip7702Auth,
    chain::ChainSpec,
    constants::SIMULATION_SENDER,
    da::{DAGasBlockData, DAGasData},
    v0_7::{UserOperation, UserOperationBuilder, UserOperationRequiredFields},
};
use rundler_utils::authorization_utils;
use tracing::instrument;

use super::is_base_fee_too_low;
use crate::{
    AggregatorOut, AggregatorSimOut, AlloyProvider, BlockHashOrNumber, BundleHandler, DAGasOracle,
    DAGasProvider, DepositInfo, EntryPoint, EntryPointProvider as EntryPointProviderTrait,
    ExecutionResult, HandleOpsOut, ProviderResult, SignatureAggregator, SimulationProvider,
    SimulationTransactionRequest, TransactionRequest,
};

/// Entry point provider for v0.7
#[derive(Clone)]
pub struct EntryPointProvider<AP, D> {
    i_entry_point: IEntryPointInstance<AP, AnyNetwork>,
    da_gas_oracle: D,
    max_verification_gas: u64,
    max_simulate_handle_ops_gas: u64,
    max_gas_estimation_gas: u64,
    max_aggregation_gas: u64,
    chain_spec: ChainSpec,
    ep_version: EntryPointVersion,
}

impl<AP, D> EntryPointProvider<AP, D>
where
    AP: AlloyProvider + Clone,
{
    /// Create a new `EntryPoint` instance for v0.7 ABI
    /// PANICS if entry point version is < v0.7
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_spec: ChainSpec,
        ep_version: EntryPointVersion,
        max_verification_gas: u64,
        max_simulate_handle_ops_gas: u64,
        max_gas_estimation_gas: u64,
        max_aggregation_gas: u64,
        provider: AP,
        da_gas_oracle: D,
    ) -> Self {
        if ep_version < EntryPointVersion::V0_7 {
            panic!("entry point version must be >= v0.7")
        }

        Self {
            i_entry_point: IEntryPointInstance::new(
                chain_spec.entry_point_address(ep_version),
                provider.clone(),
            ),
            da_gas_oracle,
            max_verification_gas,
            max_simulate_handle_ops_gas,
            max_gas_estimation_gas,
            max_aggregation_gas,
            chain_spec,
            ep_version,
        }
    }
}

#[async_trait::async_trait]
impl<AP, D> EntryPoint for EntryPointProvider<AP, D>
where
    AP: AlloyProvider,
    D: Send + Sync,
{
    fn version(&self) -> EntryPointVersion {
        EntryPointVersion::V0_7
    }

    fn address(&self) -> &Address {
        self.i_entry_point.address()
    }

    #[instrument(skip_all)]
    async fn balance_of(
        &self,
        address: Address,
        block_id: Option<BlockId>,
    ) -> ProviderResult<U256> {
        let ret = block_id
            .map_or(self.i_entry_point.balanceOf(address), |bid| {
                self.i_entry_point.balanceOf(address).block(bid)
            })
            .call()
            .await?;

        Ok(ret)
    }

    #[instrument(skip_all)]
    async fn get_deposit_info(
        &self,
        address: Address,
        block_id: Option<BlockId>,
    ) -> ProviderResult<DepositInfo> {
        block_id
            .map_or(self.i_entry_point.getDepositInfo(address), |bid| {
                self.i_entry_point.getDepositInfo(address).block(bid)
            })
            .call()
            .await
            .map_err(Into::into)
            .map(|r| r.into())
    }

    #[instrument(skip_all)]
    async fn get_balances(&self, addresses: Vec<Address>) -> ProviderResult<Vec<U256>> {
        let helper_addr = Address::random();
        let helper = GetEntryPointBalances::new(helper_addr, self.i_entry_point.provider());
        let mut overrides = StateOverride::default();
        let account = AccountOverride {
            code: Some(GetEntryPointBalances::DEPLOYED_BYTECODE.clone()),
            ..Default::default()
        };
        overrides.insert(helper_addr, account);
        let ret = helper
            .getBalances(*self.address(), addresses.clone())
            .state(overrides)
            .call()
            .await?;

        if ret.len() != addresses.len() {
            return Err(anyhow::anyhow!(
                "expected {} balances, got {}",
                addresses.len(),
                ret.len()
            )
            .into());
        }
        Ok(ret)
    }
}

#[async_trait::async_trait]
impl<AP, D> SignatureAggregator for EntryPointProvider<AP, D>
where
    AP: AlloyProvider,
    D: Send + Sync,
{
    type UO = UserOperation;

    #[instrument(skip_all)]
    async fn aggregate_signatures(
        &self,
        aggregator_address: Address,
        ops: Vec<Self::UO>,
    ) -> ProviderResult<Option<Bytes>> {
        let aggregator = IAggregator::new(aggregator_address, self.i_entry_point.provider());

        let ops_len = ops.len();
        let da_gas: u64 = ops
            .iter()
            .map(|op| {
                op.pre_verification_da_gas_limit(&self.chain_spec, Some(ops_len))
                    .try_into()
                    .unwrap_or(u64::MAX)
            })
            .sum::<u64>();

        let packed_ops = ops.into_iter().map(|op| op.pack()).collect();

        let result = aggregator
            .aggregateSignatures(packed_ops)
            .gas(self.max_aggregation_gas.saturating_add(da_gas))
            .call()
            .await;

        match result {
            Ok(ret) => Ok(Some(ret)),
            Err(ContractError::TransportError(TransportError::ErrorResp(resp))) => {
                if let Some(revert) = resp.as_revert_data() {
                    let msg = format!(
                        "Aggregator contract should aggregate signatures. Revert: {revert}",
                    );
                    tracing::error!(msg);
                    Err(anyhow::anyhow!(msg).into())
                } else {
                    Err(TransportError::ErrorResp(resp).into())
                }
            }
            Err(error) => Err(error).context("aggregator contract should aggregate signatures")?,
        }
    }

    #[instrument(skip_all)]
    async fn validate_user_op_signature(
        &self,
        aggregator_address: Address,
        user_op: Self::UO,
    ) -> ProviderResult<AggregatorOut> {
        let aggregator = IAggregator::new(aggregator_address, self.i_entry_point.provider());
        let da_gas = user_op
            .pre_verification_da_gas_limit(&self.chain_spec, Some(1))
            .try_into()
            .unwrap_or(u64::MAX);

        let result = aggregator
            .validateUserOpSignature(user_op.pack())
            .gas(self.max_verification_gas.saturating_add(da_gas))
            .call()
            .await;

        match result {
            Ok(ret) => Ok(AggregatorOut::SuccessWithInfo(AggregatorSimOut {
                address: aggregator_address,
                signature: ret,
            })),
            Err(ContractError::TransportError(TransportError::ErrorResp(resp))) => {
                if let Some(revert) = resp.as_revert_data() {
                    Ok(AggregatorOut::ValidationReverted(revert))
                } else {
                    Err(TransportError::ErrorResp(resp).into())
                }
            }
            Err(error) => Err(error.into()),
        }
    }
}

#[async_trait::async_trait]
impl<AP, D> BundleHandler for EntryPointProvider<AP, D>
where
    AP: AlloyProvider,
    D: Send + Sync,
{
    type UO = UserOperation;

    #[instrument(skip_all)]
    async fn call_handle_ops(
        &self,
        mut ops_per_aggregator: Vec<UserOpsPerAggregator<UserOperation>>,
        sender_eoa: Address,
        gas_limit: u64,
        gas_fees: GasFees,
        proxy: Option<Address>,
        validation_only: bool,
    ) -> ProviderResult<HandleOpsOut> {
        let mut expected_failure_index: Option<usize> = None;
        if validation_only && proxy.is_none() {
            if ops_per_aggregator.is_empty() {
                return Err(anyhow::anyhow!("bundle must have at least one aggregator").into());
            }

            expected_failure_index = Some(push_validation_only_failing_op(
                &mut ops_per_aggregator,
                // Trigger an AA10 error
                UserOperationBuilder::new(
                    &self.chain_spec,
                    self.ep_version,
                    UserOperationRequiredFields {
                        sender: self.chain_spec.entry_point_address(self.ep_version),
                        nonce: U256::ZERO,
                        call_data: Bytes::new(),
                        call_gas_limit: 0,
                        verification_gas_limit: 0,
                        pre_verification_gas: 0,
                        max_fee_per_gas: 0,
                        max_priority_fee_per_gas: 0,
                        signature: Bytes::new(),
                    },
                )
                .factory(
                    self.chain_spec.entry_point_address(self.ep_version),
                    Bytes::new(),
                )
                .build(),
            ));
        }

        let simulation_gas_fees = if self.chain_spec.bundle_simulation_omit_gas_fees {
            None
        } else {
            Some(gas_fees)
        };

        let tx = get_handle_ops_call(
            &self.i_entry_point,
            ops_per_aggregator,
            sender_eoa,
            gas_limit,
            simulation_gas_fees,
            proxy,
            self.chain_spec.id,
        );
        // alloy's `call` defaults to `pending`, which includes the node's txpool. A builder
        // transaction that is still pending there, e.g. a replacement that later loses to the
        // original, would make its ops fail with AA25 here, and the proposer would remove them
        // from the pool.
        let res = self
            .i_entry_point
            .provider()
            .call(tx.into())
            .block(BlockId::latest())
            .await;

        match res {
            Ok(_) => return Ok(HandleOpsOut::Success),
            Err(TransportError::ErrorResp(resp)) => {
                // Rejected before execution, so there is nothing to attribute to an op.
                if is_base_fee_too_low(&resp.message) {
                    return Ok(HandleOpsOut::Underpriced);
                }

                let ret = Self::decode_handle_ops_revert(&resp.message, &resp.as_revert_data())
                    .ok_or_else(|| TransportError::ErrorResp(resp))?;

                let Some(expected_failure_index) = expected_failure_index else {
                    return Ok(ret);
                };

                match ret {
                    HandleOpsOut::Success => {
                        tracing::error!(
                            "v0.7 bundle validation should always fail due to injected op"
                        );
                        Err(anyhow::anyhow!(
                            "v0.7 bundle validation should always fail due to injected op"
                        )
                        .into())
                    }
                    HandleOpsOut::FailedOp(index, message) => {
                        if index == expected_failure_index {
                            Ok(HandleOpsOut::Success)
                        } else {
                            Ok(HandleOpsOut::FailedOp(index, message))
                        }
                    }
                    _ => Ok(ret),
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    fn get_send_bundle_transaction(
        &self,
        ops_per_aggregator: Vec<UserOpsPerAggregator<UserOperation>>,
        sender_eoa: Address,
        gas_limit: u64,
        gas_fees: GasFees,
        proxy: Option<Address>,
    ) -> TransactionRequest {
        get_handle_ops_call(
            &self.i_entry_point,
            ops_per_aggregator,
            sender_eoa,
            gas_limit,
            Some(gas_fees),
            proxy,
            self.chain_spec.id,
        )
    }

    fn decode_handle_ops_revert(
        message: &str,
        revert_data: &Option<Bytes>,
    ) -> Option<HandleOpsOut> {
        decode_handle_ops_revert(message, revert_data)
    }

    fn decode_ops_from_calldata(
        chain_spec: &ChainSpec,
        address: Address,
        calldata: &Bytes,
        auth_list: &[Eip7702Auth],
    ) -> Vec<UserOpsPerAggregator<UserOperation>> {
        decode_ops_from_calldata(chain_spec, address, calldata, auth_list)
    }
}

#[async_trait::async_trait]
impl<AP, D> DAGasProvider for EntryPointProvider<AP, D>
where
    AP: AlloyProvider,
    D: DAGasOracle,
{
    type UO = UserOperation;

    #[instrument(skip_all)]
    async fn calc_da_gas(
        &self,
        user_op: UserOperation,
        block: BlockHashOrNumber,
        gas_price: u128,
        bundle_size: usize,
    ) -> ProviderResult<(u128, DAGasData, DAGasBlockData)> {
        let au = user_op.authorization_tuple().cloned();
        let extra_data_len = user_op.extra_data_len(bundle_size);

        let txn_req = self
            .i_entry_point
            .handleOps(vec![user_op.pack()], Address::random())
            .from(SIMULATION_SENDER)
            .into_transaction_request();

        let data = txn_req.inner.input.into_input().unwrap();

        // TODO(bundle): assuming a bundle size of 1
        let bundle_data = super::max_bundle_transaction_data(
            *self.i_entry_point.address(),
            data,
            gas_price,
            au.as_ref(),
        );

        self.da_gas_oracle
            .estimate_da_gas(
                bundle_data,
                *self.i_entry_point.address(),
                block,
                gas_price,
                extra_data_len,
            )
            .await
    }
}

#[async_trait::async_trait]
impl<AP, D> SimulationProvider for EntryPointProvider<AP, D>
where
    AP: AlloyProvider,
    D: Send + Sync,
{
    type UO = UserOperation;

    fn get_tracer_simulate_validation_call(
        &self,
        user_op: Self::UO,
    ) -> ProviderResult<(SimulationTransactionRequest, StateOverride)> {
        let addr = *self.i_entry_point.address();
        let da_gas = user_op
            .pre_verification_da_gas_limit(&self.chain_spec, Some(1))
            .try_into()
            .unwrap_or(u64::MAX);

        let mut override_ep = StateOverride::default();
        add_simulations_override(
            self.get_simulations_bytecode().clone(),
            &mut override_ep,
            addr,
        );

        add_authorization_tuple(
            user_op.sender(),
            user_op.authorization_tuple(),
            &mut override_ep,
        );

        let ep_simulations =
            IEntryPointSimulationsInstance::new(addr, self.i_entry_point.provider());

        let call = ep_simulations
            .simulateValidation(user_op.pack())
            .gas(self.max_verification_gas.saturating_add(da_gas))
            .from(SIMULATION_SENDER)
            .into_transaction_request();

        Ok((
            super::validation_simulation_request(call, &self.chain_spec, self.max_verification_gas),
            override_ep,
        ))
    }

    fn get_state_gas_simulate_handle_op_call(
        &self,
        op: Self::UO,
        skip_post_op: bool,
        target: Address,
        target_call_data: Bytes,
        gas: u64,
        mut state_override: StateOverride,
    ) -> ProviderResult<(TransactionRequest, StateOverride)> {
        let addr = *self.i_entry_point.address();
        add_state_gas_simulation_override(
            self.get_simulations_bytecode().clone(),
            self.ep_version,
            &mut state_override,
            addr,
        );
        add_authorization_tuple(op.sender(), op.authorization_tuple(), &mut state_override);

        let ep_simulations =
            IEntryPointSimulationsInstance::new(addr, self.i_entry_point.provider());
        let call = if skip_post_op {
            ep_simulations
                .simulateHandleOpNoPostOp(op.pack(), target, target_call_data)
                .gas(gas)
                .from(SIMULATION_SENDER)
                .into_transaction_request()
        } else {
            ep_simulations
                .simulateHandleOp(op.pack(), target, target_call_data)
                .gas(gas)
                .from(SIMULATION_SENDER)
                .into_transaction_request()
        };
        Ok((call.inner, state_override))
    }

    #[instrument(skip_all)]
    async fn simulate_validation(
        &self,
        user_op: Self::UO,
        block_id: Option<BlockId>,
    ) -> ProviderResult<Result<ValidationOutput, ValidationRevert>> {
        let (tx, overrides) = self.get_tracer_simulate_validation_call(user_op)?;
        let mut call = self.i_entry_point.provider().call(tx);
        if let Some(block_id) = block_id {
            call = call.block(block_id);
        }

        let result = call.overrides(overrides).await;

        match result {
            Ok(output) => {
                let out = ValidationResultV0_7::abi_decode(&output)
                    .context("failed to decode validation result")?;
                Ok(Ok(out.try_into().map_err(anyhow::Error::msg)?))
            }
            Err(TransportError::ErrorResp(resp)) => {
                if let Some(revert) = resp.as_revert_data() {
                    Ok(Err(decode_validation_revert(&revert)))
                } else {
                    Err(TransportError::ErrorResp(resp).into())
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    #[instrument(skip_all)]
    async fn simulate_handle_op(
        &self,
        op: Self::UO,
        target: Address,
        target_call_data: Bytes,
        block_id: BlockId,
        state_override: StateOverride,
    ) -> ProviderResult<Result<ExecutionResult, ValidationRevert>> {
        simulate_handle_op_inner(
            &self.chain_spec,
            self.get_simulations_bytecode().clone(),
            self.max_simulate_handle_ops_gas,
            &self.i_entry_point,
            op,
            target,
            target_call_data,
            block_id,
            state_override,
            false,
        )
        .await
    }

    #[instrument(skip_all)]
    async fn simulate_handle_op_estimate_gas(
        &self,
        op: Self::UO,
        target: Address,
        target_call_data: Bytes,
        block_id: BlockId,
        state_override: StateOverride,
    ) -> ProviderResult<Result<ExecutionResult, ValidationRevert>> {
        simulate_handle_op_inner(
            &self.chain_spec,
            self.get_simulations_bytecode().clone(),
            self.max_gas_estimation_gas,
            &self.i_entry_point,
            op,
            target,
            target_call_data,
            block_id,
            state_override,
            true,
        )
        .await
    }

    fn decode_simulate_handle_ops_revert(
        revert_data: &Bytes,
    ) -> ProviderResult<Result<ExecutionResult, ValidationRevert>> {
        // v0.7 doesn't encode execution results in the revert data
        // so we can just decode as validation revert
        Ok(Err(decode_validation_revert(revert_data)))
    }

    fn simulation_should_revert(&self) -> bool {
        false
    }

    fn get_simulations_bytecode(&self) -> &Bytes {
        match self.ep_version {
            EntryPointVersion::V0_6 => {
                unreachable!("v0.7 entry point ABI created with v0.6 entry point version")
            }
            EntryPointVersion::V0_7 => &ENTRY_POINT_SIMULATIONS_V0_7_DEPLOYED_BYTECODE,
            EntryPointVersion::V0_8 => &ENTRY_POINT_SIMULATIONS_V0_8_DEPLOYED_BYTECODE,
            EntryPointVersion::V0_9 => &ENTRY_POINT_SIMULATIONS_V0_9_DEPLOYED_BYTECODE,
        }
    }
}

impl<AP, D> EntryPointProviderTrait<UserOperation> for EntryPointProvider<AP, D>
where
    AP: AlloyProvider,
    D: DAGasOracle,
{
}

fn add_simulations_override(
    simulations_bytecode: Bytes,
    state_override: &mut StateOverride,
    addr: Address,
) {
    // Do nothing if the caller has already overridden the entry point code.
    // We'll trust they know what they're doing and not replace their code.
    // This is needed for call gas estimation, where the entry point is
    // replaced with a proxy and the simulations bytecode is elsewhere.
    state_override
        .entry(addr)
        .or_insert_with(|| AccountOverride {
            code: Some(simulations_bytecode),
            ..Default::default()
        });
}

/// Storage slot of `EntryPointSimulations._senderCreator` per version (`forge inspect
/// EntryPointSimulations storageLayout` in `crates/contracts/contracts/v0_*`).
fn sender_creator_slot(version: EntryPointVersion) -> Option<U256> {
    match version {
        EntryPointVersion::V0_6 => None,
        EntryPointVersion::V0_7 => Some(U256::from(6)),
        EntryPointVersion::V0_8 | EntryPointVersion::V0_9 => Some(U256::from(4)),
    }
}

/// Merges the state-gas simulation's entry point override into the caller's: the simulations
/// code, unless the caller overrode the code, and `EntryPointSimulations._senderCreator`. The
/// caller's other fields for the entry point (balance, storage) are kept.
///
/// Every simulation stores the `SenderCreator` address in that slot (`initSenderCreator`). Under
/// a code override the slot is empty in the real entry point's storage, so the write would be
/// charged EIP-8037 state gas for a new slot that no real `handleOps` creates. Pre-set to the
/// value it is about to receive (the address of the entry point's first CREATE), the write is a
/// no-op.
fn add_state_gas_simulation_override(
    simulations_bytecode: Bytes,
    version: EntryPointVersion,
    state_override: &mut StateOverride,
    addr: Address,
) {
    let account = state_override.entry(addr).or_default();
    if account.code.is_none() {
        account.code = Some(simulations_bytecode);
    }
    let Some(slot) = sender_creator_slot(version) else {
        return;
    };
    let value = B256::left_padding_from(addr.create(1).as_slice());
    // A full `state` replaces the storage, and a node rejects it alongside a `stateDiff`.
    let storage = match &mut account.state {
        Some(state) => state,
        None => account.state_diff.get_or_insert_with(Default::default),
    };
    storage.insert(B256::from(slot), value);
}

/// Build the `handleOps`/`handleAggregatedOps` transaction request.
///
/// `gas_fees` of `None` leaves the fee caps unset, which skips the node's fee
/// validation on an `eth_call`. Only pass `None` for validation calls, never for a
/// request that will be submitted onchain.
fn get_handle_ops_call<AP: AlloyProvider>(
    entry_point: &IEntryPointInstance<AP, AnyNetwork>,
    ops_per_aggregator: Vec<UserOpsPerAggregator<UserOperation>>,
    sender_eoa: Address,
    gas_limit: u64,
    gas_fees: Option<GasFees>,
    proxy: Option<Address>,
    chain_id: u64,
) -> TransactionRequest {
    let mut authorization_list: Vec<SignedAuthorization> = vec![];
    let mut ops_per_aggregator: Vec<UserOpsPerAggregatorV0_7> = ops_per_aggregator
        .into_iter()
        .map(|uoa| UserOpsPerAggregatorV0_7 {
            userOps: uoa
                .user_ops
                .into_iter()
                .map(|op| {
                    if let Some(authorization) = op.authorization_tuple() {
                        authorization_list.push(SignedAuthorization::from(authorization.clone()));
                    }
                    op.pack()
                })
                .collect(),
            aggregator: uoa.aggregator,
            signature: uoa.signature,
        })
        .collect();

    let mut txn_request =
        if ops_per_aggregator.len() == 1 && ops_per_aggregator[0].aggregator == Address::ZERO {
            entry_point
                .handleOps(ops_per_aggregator.swap_remove(0).userOps, sender_eoa)
                .chain_id(chain_id)
                .from(SIMULATION_SENDER)
                .into_transaction_request()
                .inner
        } else {
            entry_point
                .handleAggregatedOps(ops_per_aggregator, sender_eoa)
                .chain_id(chain_id)
                .from(SIMULATION_SENDER)
                .into_transaction_request()
                .inner
        };

    txn_request = txn_request.from(sender_eoa).gas_limit(gas_limit);

    if let Some(gas_fees) = gas_fees {
        txn_request = txn_request
            .max_fee_per_gas(gas_fees.max_fee_per_gas)
            .max_priority_fee_per_gas(gas_fees.max_priority_fee_per_gas);
    }

    if !authorization_list.is_empty() {
        txn_request = txn_request.with_authorization_list(authorization_list);
    }
    if let Some(proxy) = proxy {
        txn_request = txn_request.to(proxy);
    }

    txn_request
}

/// Decodes raw validation revert bytes from a v0.7 entry point
pub fn decode_validation_revert(err_bytes: &Bytes) -> ValidationRevert {
    if let Ok(rev) = SolContractError::<IEntryPointErrors>::abi_decode(err_bytes) {
        match rev {
            SolContractError::CustomError(IEntryPointErrors::FailedOp(f)) => f.into(),
            SolContractError::CustomError(IEntryPointErrors::FailedOpWithRevert(f)) => f.into(),
            SolContractError::CustomError(IEntryPointErrors::SignatureValidationFailed(f)) => {
                ValidationRevert::EntryPoint(format!(
                    "Aggregator signature validation failed: {}",
                    f.aggregator
                ))
            }
            SolContractError::Revert(r) => r.into(),
            SolContractError::Panic(p) => p.into(),
        }
    } else {
        ValidationRevert::Unknown(err_bytes.clone())
    }
}

/// Decode user ops from calldata
pub fn decode_ops_from_calldata(
    chain_spec: &ChainSpec,
    address: Address,
    calldata: &Bytes,
    tx_auth_list: &[Eip7702Auth],
) -> Vec<UserOpsPerAggregator<UserOperation>> {
    let Some(ep_version) = chain_spec.entry_point_version(address) else {
        return vec![];
    };
    if !super::handle_ops_calldata_is_compact::<handleOpsCall, handleAggregatedOpsCall>(calldata) {
        return vec![];
    }
    let entry_point_calls = match IEntryPointCalls::abi_decode(calldata) {
        Ok(entry_point_calls) => entry_point_calls,
        Err(_) => return vec![],
    };

    // Recovering an authorization's signer is slow, so recover each one once, the first
    // time an operation needs it, rather than once per operation.
    let authorities = OnceCell::new();
    let sender_auth = |sender: Address| {
        authorities
            .get_or_init(|| {
                tx_auth_list
                    .iter()
                    .filter_map(|auth| Some((auth.recover_authority().ok()?, auth)))
                    .collect::<Vec<_>>()
            })
            .iter()
            .find(|(authority, _)| *authority == sender)
            .map(|(_, auth)| (*auth).clone())
    };

    match entry_point_calls {
        IEntryPointCalls::handleOps(handle_ops_call) => {
            let ops = handle_ops_call
                .ops
                .into_iter()
                .filter_map(|op| {
                    let maybe_auth = sender_auth(op.sender);

                    UserOperationBuilder::from_packed(op, chain_spec, ep_version, maybe_auth)
                        .ok()
                        .map(|uo| uo.build())
                })
                .collect();

            vec![UserOpsPerAggregator {
                user_ops: ops,
                aggregator: Address::ZERO,
                signature: Bytes::new(),
            }]
        }
        IEntryPointCalls::handleAggregatedOps(handle_aggregated_ops_call) => {
            handle_aggregated_ops_call
                .opsPerAggregator
                .into_iter()
                .map(|ops| UserOpsPerAggregator {
                    user_ops: ops
                        .userOps
                        .into_iter()
                        .filter_map(|op| {
                            let maybe_auth = sender_auth(op.sender);

                            UserOperationBuilder::from_packed(
                                op, chain_spec, ep_version, maybe_auth,
                            )
                            .ok()
                            .map(|uo| uo.build())
                        })
                        .collect(),
                    aggregator: ops.aggregator,
                    signature: ops.signature,
                })
                .collect()
        }
        _ => vec![],
    }
}

/// Decode the revert data from a call to `handleOps` for v0.7+
pub fn decode_handle_ops_revert(
    message: &str,
    revert_data: &Option<Bytes>,
) -> Option<HandleOpsOut> {
    let Some(revert_data) = revert_data else {
        return message
            .contains("revert")
            .then(|| HandleOpsOut::Revert(Bytes::new()));
    };

    if let Ok(err) = IEntryPointErrors::abi_decode(revert_data) {
        let ret = match err {
            IEntryPointErrors::FailedOp(FailedOp { opIndex, reason }) => {
                HandleOpsOut::FailedOp(opIndex.try_into().unwrap_or(usize::MAX), reason)
            }
            IEntryPointErrors::FailedOpWithRevert(FailedOpWithRevert {
                opIndex,
                reason,
                inner,
            }) => HandleOpsOut::FailedOp(
                opIndex.try_into().unwrap_or(usize::MAX),
                format!("{reason}:{inner}"),
            ),
            IEntryPointErrors::SignatureValidationFailed(failure) => {
                HandleOpsOut::SignatureValidationFailed(failure.aggregator)
            }
        };
        Some(ret)
    } else {
        Some(HandleOpsOut::Revert(revert_data.clone()))
    }
}

#[allow(clippy::too_many_arguments)]
async fn simulate_handle_op_inner<AP: AlloyProvider>(
    chain_spec: &ChainSpec,
    simulations_bytecode: Bytes,
    execution_gas_limit: u64,
    entry_point: &IEntryPointInstance<AP, AnyNetwork>,
    op: UserOperation,
    target: Address,
    target_call_data: Bytes,
    block_id: BlockId,
    mut state_override: StateOverride,
    skip_post_op: bool,
) -> ProviderResult<Result<ExecutionResult, ValidationRevert>> {
    let da_gas = op
        .pre_verification_da_gas_limit(chain_spec, Some(1))
        .try_into()
        .unwrap_or(u64::MAX);

    add_simulations_override(
        simulations_bytecode,
        &mut state_override,
        *entry_point.address(),
    );

    add_authorization_tuple(op.sender(), op.authorization_tuple(), &mut state_override);

    let ep_simulations =
        IEntryPointSimulations::new(*entry_point.address(), entry_point.provider());

    let res = if skip_post_op {
        ep_simulations
            .simulateHandleOpNoPostOp(op.pack(), target, target_call_data)
            .block(block_id)
            .gas(execution_gas_limit.saturating_add(da_gas))
            .state(state_override)
            .from(SIMULATION_SENDER)
            .call()
            .await
    } else {
        ep_simulations
            .simulateHandleOp(op.pack(), target, target_call_data)
            .block(block_id)
            .gas(execution_gas_limit.saturating_add(da_gas))
            .state(state_override)
            .from(SIMULATION_SENDER)
            .call()
            .await
    };

    match res {
        Ok(output) => Ok(Ok(output.try_into()?)),
        Err(ContractError::TransportError(TransportError::ErrorResp(resp))) => {
            if let Some(revert) = resp.as_revert_data() {
                Ok(Err(decode_validation_revert(&revert)))
            } else {
                Err(TransportError::ErrorResp(resp).into())
            }
        }
        Err(error) => Err(error.into()),
    }
}

impl From<DepositInfoV0_7> for DepositInfo {
    fn from(deposit_info: DepositInfoV0_7) -> Self {
        Self {
            deposit: deposit_info.deposit,
            staked: deposit_info.staked,
            stake: U256::from(deposit_info.stake),
            unstake_delay_sec: deposit_info.unstakeDelaySec,
            withdraw_time: deposit_info.withdrawTime.to(),
        }
    }
}

impl TryFrom<ExecutionResultV0_7> for ExecutionResult {
    type Error = anyhow::Error;

    fn try_from(result: ExecutionResultV0_7) -> Result<Self, Self::Error> {
        let account = rundler_types::parse_validation_data(result.accountValidationData);
        let paymaster = rundler_types::parse_validation_data(result.paymasterValidationData);
        let intersect_range = account
            .valid_time_range()
            .intersect(paymaster.valid_time_range());

        Ok(ExecutionResult {
            pre_op_gas: result
                .preOpGas
                .try_into()
                .context("preOpGas should fit in u128")?,
            paid: result.paid,
            valid_after: intersect_range.valid_after,
            valid_until: intersect_range.valid_until,
            target_success: result.targetSuccess,
            target_result: result.targetResult,
        })
    }
}

fn add_authorization_tuple(
    sender: Address,
    authorization: Option<&Eip7702Auth>,
    state_override: &mut StateOverride,
) {
    if let Some(authorization) = authorization {
        authorization_utils::apply_7702_overrides(state_override, sender, authorization.address);
    }
}

/// Appends the op that ends a validation-only `handleOps` call and returns its index, the
/// `FailedOp` the call should end with. The op fails with AA10 once every op before it has been
/// validated, so the call never reaches execution.
///
/// It never joins an aggregator's group. The entry point has each aggregator check the
/// signatures of its whole group before validating any op, and this op would fail that check,
/// hiding the result of every op in the bundle.
fn push_validation_only_failing_op(
    ops_per_aggregator: &mut Vec<UserOpsPerAggregator<UserOperation>>,
    failing_op: UserOperation,
) -> usize {
    let index = ops_per_aggregator
        .iter()
        .map(|agg| agg.user_ops.len())
        .sum();
    match ops_per_aggregator.last_mut() {
        Some(last) if last.aggregator == Address::ZERO => last.user_ops.push(failing_op),
        _ => ops_per_aggregator.push(UserOpsPerAggregator {
            user_ops: vec![failing_op],
            aggregator: Address::ZERO,
            signature: Bytes::new(),
        }),
    }
    index
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use alloy_provider::RootProvider;

    use super::*;

    #[test]
    fn test_validation_only_failing_op_avoids_aggregator_groups() {
        let chain_spec = ChainSpec::default();
        let op = |byte: u8| {
            UserOperationBuilder::new(
                &chain_spec,
                EntryPointVersion::V0_7,
                UserOperationRequiredFields {
                    sender: Address::repeat_byte(byte),
                    nonce: U256::ZERO,
                    call_data: Bytes::new(),
                    call_gas_limit: 0,
                    verification_gas_limit: 0,
                    pre_verification_gas: 0,
                    max_fee_per_gas: 0,
                    max_priority_fee_per_gas: 0,
                    signature: Bytes::new(),
                },
            )
            .build()
        };
        let group = |aggregator: Address, ops: Vec<UserOperation>| UserOpsPerAggregator {
            user_ops: ops,
            aggregator,
            signature: Bytes::new(),
        };
        let aggregator = Address::repeat_byte(0xaa);

        // Without an aggregator, it joins the last group after its ops
        let mut ops = vec![group(Address::ZERO, vec![op(1), op(2)])];
        assert_eq!(push_validation_only_failing_op(&mut ops, op(0xff)), 2);
        assert_eq!(
            ops,
            vec![group(Address::ZERO, vec![op(1), op(2), op(0xff)])]
        );

        // After an aggregator's group, it gets a group of its own, last
        let mut ops = vec![
            group(Address::ZERO, vec![op(1)]),
            group(aggregator, vec![op(2)]),
        ];
        assert_eq!(push_validation_only_failing_op(&mut ops, op(0xff)), 2);
        assert_eq!(
            ops,
            vec![
                group(Address::ZERO, vec![op(1)]),
                group(aggregator, vec![op(2)]),
                group(Address::ZERO, vec![op(0xff)]),
            ]
        );

        // A single aggregated op, the case a single-op bundle check meets
        let mut ops = vec![group(aggregator, vec![op(2)])];
        assert_eq!(push_validation_only_failing_op(&mut ops, op(0xff)), 1);
        assert_eq!(ops[1], group(Address::ZERO, vec![op(0xff)]));
    }

    /// The simulation's `SenderCreator` slot is pre-set to the entry point's first CREATE
    /// address, alongside (not instead of) the simulations code override.
    #[test]
    fn test_sender_creator_override() {
        let ep = address!("0000000071727De22E5E9d8BAf0edAc6f37da032");
        for (version, slot) in [
            (EntryPointVersion::V0_7, 6u64),
            (EntryPointVersion::V0_8, 4),
            (EntryPointVersion::V0_9, 4),
        ] {
            let mut state_override = StateOverride::default();
            add_state_gas_simulation_override(
                Bytes::from_static(&[1]),
                version,
                &mut state_override,
                ep,
            );

            let account = &state_override[&ep];
            assert_eq!(account.code, Some(Bytes::from_static(&[1])));
            let state_diff = account.state_diff.as_ref().unwrap();
            assert_eq!(state_diff.len(), 1);
            let value = state_diff[&B256::from(U256::from(slot))];
            assert_eq!(Address::from_word(value), ep.create(1));
        }
    }

    /// The caller's entry point override is merged with the simulation's, not replaced.
    #[test]
    fn test_state_gas_simulation_override_keeps_caller_override() {
        let ep = address!("0000000071727De22E5E9d8BAf0edAc6f37da032");
        let user_slot = B256::from(U256::from(100));
        let sender_creator = B256::from(U256::from(6));
        let other = address!("fd5d8F31bDd2A41Aca1866a51C6b11DC0C6fA545");

        // balance and stateDiff: both kept, and the simulations code added
        let mut state_override = StateOverride::default();
        state_override.insert(
            ep,
            AccountOverride {
                balance: Some(U256::from(7)),
                state_diff: Some([(user_slot, B256::with_last_byte(1))].into_iter().collect()),
                ..Default::default()
            },
        );
        state_override.insert(
            other,
            AccountOverride {
                balance: Some(U256::from(9)),
                ..Default::default()
            },
        );
        add_state_gas_simulation_override(
            Bytes::from_static(&[1]),
            EntryPointVersion::V0_7,
            &mut state_override,
            ep,
        );
        let account = &state_override[&ep];
        assert_eq!(account.balance, Some(U256::from(7)));
        assert_eq!(account.code, Some(Bytes::from_static(&[1])));
        let state_diff = account.state_diff.as_ref().unwrap();
        assert_eq!(state_diff[&user_slot], B256::with_last_byte(1));
        assert!(state_diff.contains_key(&sender_creator));
        assert_eq!(state_override[&other].balance, Some(U256::from(9)));

        // a full `state` gets the slot instead of a `stateDiff`, and the caller's code is kept
        let mut state_override = StateOverride::default();
        state_override.insert(
            ep,
            AccountOverride {
                code: Some(Bytes::from_static(&[2])),
                state: Some([(user_slot, B256::with_last_byte(1))].into_iter().collect()),
                ..Default::default()
            },
        );
        add_state_gas_simulation_override(
            Bytes::from_static(&[1]),
            EntryPointVersion::V0_7,
            &mut state_override,
            ep,
        );
        let account = &state_override[&ep];
        assert_eq!(account.code, Some(Bytes::from_static(&[2])));
        assert!(account.state_diff.is_none());
        let state = account.state.as_ref().unwrap();
        assert_eq!(state.len(), 2);
        assert!(state.contains_key(&sender_creator));
    }

    /// The bundle validation call must be able to omit its fee caps, while the
    /// transaction that is actually submitted always carries them. Some chains
    /// validate `eth_call` fee caps against a base fee that doesn't match the block
    /// being executed against, rejecting correctly priced bundles.
    #[test]
    fn test_get_handle_ops_call_gas_fees_are_optional() {
        let provider =
            RootProvider::<AnyNetwork>::new_http("http://localhost:8545".parse().unwrap());
        let entry_point = IEntryPointInstance::new(Address::ZERO, provider);
        let gas_fees = GasFees {
            max_fee_per_gas: 1_000,
            max_priority_fee_per_gas: 100,
        };

        let with_fees = get_handle_ops_call(
            &entry_point,
            vec![],
            Address::ZERO,
            1_000_000,
            Some(gas_fees),
            None,
            1,
        );
        assert_eq!(with_fees.max_fee_per_gas, Some(1_000));
        assert_eq!(with_fees.max_priority_fee_per_gas, Some(100));

        let without_fees = get_handle_ops_call(
            &entry_point,
            vec![],
            Address::ZERO,
            1_000_000,
            None,
            None,
            1,
        );
        assert_eq!(without_fees.max_fee_per_gas, None);
        assert_eq!(without_fees.max_priority_fee_per_gas, None);
        // Everything else about the request is unchanged.
        assert_eq!(without_fees.gas, with_fees.gas);
        assert_eq!(without_fees.from, with_fees.from);
        assert_eq!(without_fees.input, with_fees.input);
    }

    #[test]
    fn test_decode_handle_ops_revert_failed_op() {
        let err = IEntryPointErrors::FailedOp(FailedOp {
            opIndex: U256::from(2),
            reason: "AA25 invalid account nonce".to_string(),
        });
        let revert_data = Some(Bytes::from(err.abi_encode()));

        assert_eq!(
            decode_handle_ops_revert("execution reverted", &revert_data),
            Some(HandleOpsOut::FailedOp(
                2,
                "AA25 invalid account nonce".to_string()
            ))
        );
    }

    #[test]
    fn test_decode_handle_ops_revert_unknown_data() {
        let revert_data = Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]);

        assert_eq!(
            decode_handle_ops_revert("execution reverted", &Some(revert_data.clone())),
            Some(HandleOpsOut::Revert(revert_data))
        );
    }

    #[test]
    fn test_decode_handle_ops_revert_empty_revert_missing_data() {
        assert_eq!(
            decode_handle_ops_revert("execution reverted", &None),
            Some(HandleOpsOut::Revert(Bytes::new()))
        );
    }

    #[test]
    fn test_decode_handle_ops_revert_empty_revert_empty_data() {
        assert_eq!(
            decode_handle_ops_revert("execution reverted", &Some(Bytes::new())),
            Some(HandleOpsOut::Revert(Bytes::new()))
        );
    }

    #[test]
    fn test_decode_handle_ops_revert_non_revert_error() {
        assert_eq!(decode_handle_ops_revert("out of gas", &None), None);
        assert_eq!(
            decode_handle_ops_revert("insufficient funds for gas * price + value", &None),
            None
        );
    }
}

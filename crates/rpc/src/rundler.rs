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

use std::{sync::Arc, time::Duration};

use alloy_primitives::{Address, B256, U64, U128, U256};
use anyhow::Context;
use async_trait::async_trait;
use futures_util::future;
use http::Extensions;
use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use metrics::Counter;
use metrics_derive::Metrics;
use rundler_provider::{EvmProvider, FeeEstimator, FilterBlockOption};
use rundler_types::{
    GasFees, UserOperation, UserOperationId, UserOperationVariant,
    authorization::Eip7702Auth,
    builder::{Builder as BuilderT, DelegationId, DelegationStatus},
    chain::ChainSpec,
    pool::{DroppedOp, Pool, PoolResult},
};
use tracing::instrument;

use crate::{
    eth::{EntryPointRouter, EthResult, EthRpcError, EventBlockOptions, ResolvedEventBlockOptions},
    types::{
        DropReasonOptIn, MaxBlockRange, RpcBlockOption, RpcDelegationStatus, RpcDropReason,
        RpcMinedUserOperation, RpcSuggestedGasFees, RpcUserOperation, RpcUserOperationGasPrice,
        RpcUserOperationStatus, UOStatusEnum, UserOperationStatusEnum,
    },
    utils::{self, TryIntoRundlerType},
};

/// Maximum time `rundler_getUserOperationStatus` waits for a drop reason. A little
/// above the pool's own store read timeout, to allow for a remote pool hop.
const DROP_REASON_LOOKUP_TIMEOUT: Duration = Duration::from_millis(150);

#[derive(Metrics, Clone)]
#[metrics(scope = "rpc_rundler")]
struct RundlerApiMetrics {
    #[metric(describe = "the number of drop reason lookups that failed or timed out.")]
    drop_reason_lookup_failures: Counter,
}

/// How many blocks before `droppedAtBlock` the mined lookup must start. The drop
/// recorder can be ahead of the mempool when it stamps a record, so the operation may
/// have been mined a few blocks before the recorded one. A judgement, not a derived bound.
const DROP_REASON_BLOCK_MARGIN: u64 = 16;

/// Best effort: any failure or timeout returns `None`, so the caller gets plain `unknown`
async fn lookup_drop_reason(
    uo_hash: B256,
    lookup: impl Future<Output = PoolResult<Option<DroppedOp>>>,
    timeout: Duration,
    metrics: &RundlerApiMetrics,
) -> Option<RpcDropReason> {
    match tokio::time::timeout(timeout, lookup).await {
        Ok(Ok(op)) => op.map(RpcDropReason::from),
        Ok(Err(error)) => {
            metrics.drop_reason_lookup_failures.increment(1);
            tracing::debug!("drop reason lookup failed for {uo_hash:?}: {error}");
            None
        }
        Err(_) => {
            metrics.drop_reason_lookup_failures.increment(1);
            tracing::debug!("drop reason lookup timed out for {uo_hash:?}");
            None
        }
    }
}

/// Settings for the rundler API
#[derive(Clone, Copy, Debug)]
pub struct RundlerApiSettings {
    /// Priority fee buffer percent for gas price suggestions (e.g., 30 for 30% above current)
    pub priority_fee_buffer_percent: u64,
    /// Base fee buffer percent for gas price suggestions (e.g., 50 for 1.5x base fee)
    pub base_fee_buffer_percent: u64,
    /// Whether the sponsored delegation endpoint is enabled.
    ///
    /// Disabled by default: callers can drain all available signers by submitting
    /// many delegation requests, blocking bundle sends. Enable only on trusted/gated
    /// endpoints.
    pub sponsored_delegation_enabled: bool,
}

impl Default for RundlerApiSettings {
    fn default() -> Self {
        Self {
            priority_fee_buffer_percent: 30,
            base_fee_buffer_percent: 50,
            sponsored_delegation_enabled: false,
        }
    }
}

#[rpc(client, server, namespace = "rundler")]
pub trait RundlerApi {
    /// Returns the maximum priority fee per gas required by Rundler
    #[method(name = "maxPriorityFeePerGas")]
    async fn max_priority_fee_per_gas(&self) -> RpcResult<U128>;

    /// Drops a user operation from the local mempool.
    ///
    /// Requirements:
    ///   - The user operation must contain a sender/nonce pair this is present in the local mempool.
    ///   - The user operation must pass entrypoint.simulateValidation. I.e. it must have a valid signature and verificationGasLimit
    ///   - The user operation must have zero values for: preVerificationGas, callGasLimit, calldata, and maxFeePerGas
    ///
    /// Returns none if no user operation was found, otherwise returns the hash of the removed user operation.
    #[method(name = "dropLocalUserOperation")]
    async fn drop_local_user_operation(
        &self,
        uo: RpcUserOperation,
        entry_point: Address,
    ) -> RpcResult<Option<B256>>;

    /// Gets information about a mined user operation by user operation hash, transaction hash, and entrypoint address
    #[method(name = "getMinedUserOperation")]
    async fn get_mined_user_operation(
        &self,
        uo_hash: B256,
        tx_hash: B256,
        entry_point: Address,
    ) -> RpcResult<Option<RpcMinedUserOperation>>;

    /// Gets the status of a user operation by user operation hash
    #[method(name = "getUserOperationStatus", with_extensions)]
    async fn get_user_operation_status(
        &self,
        uo_hash: B256,
        block_option: Option<RpcBlockOption>,
    ) -> RpcResult<RpcUserOperationStatus>;

    /// Gets the required fees for a sender nonce
    #[method(name = "getPendingUserOperationBySenderNonce")]
    async fn get_pending_user_operation_by_sender_nonce(
        &self,
        sender: Address,
        nonce: U256,
    ) -> RpcResult<Option<RpcUserOperation>>;

    /// Returns suggested gas prices for user operations
    #[method(name = "getUserOperationGasPrice")]
    async fn get_user_operation_gas_price(&self) -> RpcResult<RpcUserOperationGasPrice>;

    /// Sponsor an EIP-7702 delegation on behalf of the caller.
    ///
    /// The bundler pays the gas cost and immediately returns a delegation ID.
    /// Poll `rundler_delegationStatus` with the returned ID to get the transaction hash.
    /// To undelegate, set `address` to the zero address.
    ///
    /// `valid_until` is an optional Unix timestamp (seconds). If set, the
    /// delegation is silently dropped if it has not been submitted by that time.
    #[method(name = "sendSponsoredDelegation")]
    async fn send_sponsored_delegation(
        &self,
        auth: Eip7702Auth,
        valid_until: Option<u64>,
    ) -> RpcResult<B256>;

    /// Returns the status of a previously submitted sponsored delegation.
    #[method(name = "delegationStatus")]
    async fn delegation_status(&self, delegation_id: B256) -> RpcResult<RpcDelegationStatus>;
}

pub(crate) struct RundlerApi<P, F, E> {
    chain_spec: ChainSpec,
    fee_estimator: F,
    pool_server: P,
    entry_point_router: EntryPointRouter,
    evm_provider: E,
    builder: Arc<dyn BuilderT>,
    settings: RundlerApiSettings,
    metrics: RundlerApiMetrics,
}

#[async_trait]
impl<P, F, E> RundlerApiServer for RundlerApi<P, F, E>
where
    P: Pool + 'static,
    F: FeeEstimator + 'static,
    E: EvmProvider + 'static,
{
    #[instrument(skip_all, fields(rpc_method = "rundler_maxPriorityFeePerGas"))]
    async fn max_priority_fee_per_gas(&self) -> RpcResult<U128> {
        utils::safe_call_rpc_handler(
            "rundler_maxPriorityFeePerGas",
            RundlerApi::max_priority_fee_per_gas(self),
        )
        .await
    }

    #[instrument(skip_all, fields(rpc_method = "rundler_dropLocalUserOperation"))]
    async fn drop_local_user_operation(
        &self,
        user_op: RpcUserOperation,
        entry_point: Address,
    ) -> RpcResult<Option<B256>> {
        utils::safe_call_rpc_handler(
            "rundler_dropLocalUserOperation",
            RundlerApi::drop_local_user_operation(self, user_op, entry_point),
        )
        .await
    }

    #[instrument(skip_all, fields(rpc_method = "rundler_getMinedUserOperation"))]
    async fn get_mined_user_operation(
        &self,
        uo_hash: B256,
        tx_hash: B256,
        entry_point: Address,
    ) -> RpcResult<Option<RpcMinedUserOperation>> {
        utils::safe_call_rpc_handler(
            "rundler_getMinedUserOperation",
            RundlerApi::get_mined_user_operation(self, uo_hash, tx_hash, entry_point),
        )
        .await
    }

    #[instrument(skip_all, fields(rpc_method = "rundler_getUserOperationStatus"))]
    async fn get_user_operation_status(
        &self,
        ext: &Extensions,
        uo_hash: B256,
        block_option: Option<RpcBlockOption>,
    ) -> RpcResult<RpcUserOperationStatus> {
        let block_options = EventBlockOptions {
            block_option: block_option.map(|o| o.into()),
            max_block_range: ext.get::<MaxBlockRange>().map(|r| r.0),
        };
        utils::safe_call_rpc_handler(
            "rundler_getUserOperationStatus",
            RundlerApi::get_user_operation_status(
                self,
                uo_hash,
                block_options,
                ext.get::<DropReasonOptIn>().is_some_and(|d| d.0),
            ),
        )
        .await
    }

    #[instrument(
        skip_all,
        fields(rpc_method = "rundler_getPendingUserOperationBySenderNonce")
    )]
    async fn get_pending_user_operation_by_sender_nonce(
        &self,
        sender: Address,
        nonce: U256,
    ) -> RpcResult<Option<RpcUserOperation>> {
        utils::safe_call_rpc_handler(
            "rundler_getPendingUserOperationBySenderNonce",
            RundlerApi::get_pending_user_operation_by_sender_nonce(self, sender, nonce),
        )
        .await
    }

    #[instrument(skip_all, fields(rpc_method = "rundler_getUserOperationGasPrice"))]
    async fn get_user_operation_gas_price(&self) -> RpcResult<RpcUserOperationGasPrice> {
        utils::safe_call_rpc_handler(
            "rundler_getUserOperationGasPrice",
            RundlerApi::get_user_operation_gas_price(self),
        )
        .await
    }

    #[instrument(skip_all, fields(rpc_method = "rundler_sendSponsoredDelegation"))]
    async fn send_sponsored_delegation(
        &self,
        auth: Eip7702Auth,
        valid_until: Option<u64>,
    ) -> RpcResult<B256> {
        utils::safe_call_rpc_handler(
            "rundler_sendSponsoredDelegation",
            RundlerApi::send_sponsored_delegation(self, auth, valid_until),
        )
        .await
    }

    #[instrument(skip_all, fields(rpc_method = "rundler_delegationStatus"))]
    async fn delegation_status(&self, delegation_id: B256) -> RpcResult<RpcDelegationStatus> {
        utils::safe_call_rpc_handler(
            "rundler_delegationStatus",
            RundlerApi::delegation_status(self, delegation_id),
        )
        .await
    }
}

impl<P, F, E> RundlerApi<P, F, E>
where
    P: Pool,
    F: FeeEstimator,
    E: EvmProvider,
{
    pub(crate) fn new(
        chain_spec: &ChainSpec,
        entry_point_router: EntryPointRouter,
        pool_server: P,
        fee_estimator: F,
        evm_provider: E,
        builder: Arc<dyn BuilderT>,
        settings: RundlerApiSettings,
    ) -> Self {
        Self {
            chain_spec: chain_spec.clone(),
            entry_point_router,
            pool_server,
            fee_estimator,
            evm_provider,
            builder,
            settings,
            metrics: RundlerApiMetrics::default(),
        }
    }
    #[instrument(skip_all)]
    async fn max_priority_fee_per_gas(&self) -> EthResult<U128> {
        let estimate = self
            .fee_estimator
            .latest_fee_estimate()
            .await
            .context("should get required fees")?;
        let bundle_fees = GasFees {
            max_fee_per_gas: estimate
                .required_base_fee
                .saturating_add(estimate.required_priority_fee),
            max_priority_fee_per_gas: estimate.required_priority_fee,
        };
        Ok(U128::from(
            self.fee_estimator
                .required_op_fees(bundle_fees)
                .max_priority_fee_per_gas,
        ))
    }

    async fn drop_local_user_operation(
        &self,
        user_op: RpcUserOperation,
        entry_point: Address,
    ) -> EthResult<Option<B256>> {
        let Some(ep_version) = self.chain_spec.entry_point_version(entry_point) else {
            Err(EthRpcError::InvalidParams(format!(
                "Unsupported entry point: {:?}",
                entry_point
            )))?
        };

        let uo: UserOperationVariant =
            user_op.try_into_rundler_type(&self.chain_spec, ep_version)?;
        let id = uo.id();

        if uo.pre_verification_gas() != 0
            || uo.call_gas_limit() != 0
            || uo.call_data().is_empty()
            || uo.max_fee_per_gas() != 0
        {
            Err(EthRpcError::InvalidParams("Invalid user operation for drop: preVerificationGas, callGasLimit, callData, and maxFeePerGas must be zero".to_string()))?;
        }

        let valid = self
            .entry_point_router
            .check_signature(&entry_point, uo)
            .await?;
        if !valid {
            Err(EthRpcError::InvalidParams(
                "Invalid user operation for drop: invalid signature".to_string(),
            ))?;
        }

        // remove the op from the pool
        let ret = self
            .pool_server
            .remove_op_by_id(entry_point, id)
            .await
            .map_err(|e| {
                tracing::info!("Error dropping user operation: {}", e);
                EthRpcError::from(e)
            })?;

        Ok(ret)
    }

    async fn get_mined_user_operation(
        &self,
        uo_hash: B256,
        tx_hash: B256,
        entry_point: Address,
    ) -> EthResult<Option<RpcMinedUserOperation>> {
        let tx_receipt = self
            .evm_provider
            .get_transaction_receipt(tx_hash)
            .await
            .context("should have fetched tx receipt")?
            .context("Failed to fetch tx receipt")?;

        let receipt_fut = self.entry_point_router.get_receipt_from_tx_receipt(
            &entry_point,
            uo_hash,
            tx_receipt.clone(),
        );
        let uo_fut =
            self.entry_point_router
                .get_mined_from_tx_receipt(&entry_point, uo_hash, tx_receipt);

        let (uo_result, receipt_result) = future::join(uo_fut, receipt_fut).await;
        let uo = uo_result.map_err(EthRpcError::from)?;
        let receipt = receipt_result.map_err(EthRpcError::from)?;

        match (uo, receipt) {
            (Some(uo), Some(mut receipt)) => {
                // clear out the outer transaction logs from the receipt to avoid sending
                // extra data in the response. OOF - this type is a mess.
                receipt.receipt.inner.inner.inner.receipt.logs.clear();
                Ok(Some(RpcMinedUserOperation {
                    user_operation: uo.user_operation,
                    receipt,
                }))
            }
            _ => Ok(None),
        }
    }

    async fn get_user_operation_status(
        &self,
        uo_hash: B256,
        block_options: EventBlockOptions,
        include_drop_reason: bool,
    ) -> EthResult<RpcUserOperationStatus> {
        // Fetch pool status first to get preconf info for the mined query
        let op_status = self
            .pool_server
            .get_op_status(uo_hash)
            .await
            .map_err(EthRpcError::from)?;

        // Fetch mined UO + receipt.
        // If preconfirmed, we know the entry point so query it directly.
        // Otherwise, fan out to all entry points.
        let mut searched = None;
        let mined_results = if let Some(pool_status) = op_status.as_ref()
            && self.chain_spec.flashblocks_enabled
            && let Some(preconf_info) = &pool_status.preconf_info
        {
            let ret = self
                .entry_point_router
                .get_mined_and_receipt(
                    &pool_status.entry_point,
                    uo_hash,
                    Some(preconf_info.tx_hash),
                    // The preconfirmed path resolves from the known bundle transaction, so
                    // the block window is unused here.
                    ResolvedEventBlockOptions::unused(),
                )
                .await;
            match ret {
                Ok(result) => vec![result],
                Err(e) => {
                    tracing::warn!(
                        "failed to retrieve receipt for preconfirmed UO {uo_hash}: {e}. Treating as pending."
                    );
                    vec![]
                }
            }
        } else {
            // Only the log-query fan-out needs a resolved window; resolve it here so a
            // transient head-lookup failure cannot pre-empt the preconfirmed lookup above.
            let block_options = block_options
                .resolve(
                    &self.evm_provider,
                    self.entry_point_router.event_block_distance(),
                )
                .await
                .map_err(EthRpcError::from)?;
            searched = Some(block_options);

            let mined_futs = self.entry_point_router.entry_points().map(|ep| {
                self.entry_point_router
                    .get_mined_and_receipt(ep, uo_hash, None, block_options)
            });
            future::try_join_all(mined_futs)
                .await
                .map_err(EthRpcError::from)?
        };

        // Check for mined/preconfirmed receipt first (includes user operation)
        if let Some((uo_by_hash, receipt)) = mined_results.into_iter().find_map(|r| r) {
            let status = match receipt.status {
                UOStatusEnum::Mined => UserOperationStatusEnum::Mined,
                UOStatusEnum::Preconfirmed => UserOperationStatusEnum::Preconfirmed,
            };

            // For preconfirmed, include pool status since op is still in pool
            let mut rpc_status: RpcUserOperationStatus = op_status
                .map(RpcUserOperationStatus::from)
                .unwrap_or_default();

            rpc_status.status = status;
            rpc_status.receipt = Some(receipt);
            rpc_status.user_operation = Some(uo_by_hash.user_operation);

            return Ok(rpc_status);
        }

        // If found in pool, return extended status
        if let Some(pool_status) = op_status {
            return Ok(pool_status.into());
        }

        Ok(RpcUserOperationStatus {
            status: UserOperationStatusEnum::Unknown,
            receipt: None,
            user_operation: None,
            added_at_block: None,
            valid_until: None,
            valid_after: None,
            pending_bundle: None,
            drop_reason: if include_drop_reason {
                self.get_drop_reason(uo_hash, searched).await
            } else {
                None
            },
        })
    }

    /// Returns the drop reason only if the mined lookup searched every block from the
    /// drop to the head. Had the operation been mined since, the lookup would have
    /// found it, whatever the drop store missed.
    async fn get_drop_reason(
        &self,
        uo_hash: B256,
        searched: Option<ResolvedEventBlockOptions>,
    ) -> Option<RpcDropReason> {
        let searched = searched?;
        let FilterBlockOption::Range {
            from_block: Some(from),
            to_block: Some(to),
        } = searched.block_option
        else {
            return None;
        };
        let (mut from, to) = (from.as_number()?, to.as_number()?);

        let reason = lookup_drop_reason(
            uo_hash,
            self.pool_server.get_dropped_op(uo_hash),
            DROP_REASON_LOOKUP_TIMEOUT,
            &self.metrics,
        )
        .await?;
        let dropped_at_block = reason.dropped_at_block?.to::<u64>();

        // The range has to reach the head as it is now: a block that landed while the
        // lookup ran may have mined the operation.
        if to < self.evm_provider.get_block_number().await.ok()? {
            return None;
        }
        if !searched.caller_supplied
            && let Some(fallback) = self.entry_point_router.event_block_distance_fallback()
        {
            // the lookup may have retried over this narrower range
            let fallback = searched
                .max_block_range
                .map_or(fallback, |m| fallback.min(m));
            from = from.max(to.saturating_sub(fallback));
        }

        (from <= dropped_at_block.saturating_sub(DROP_REASON_BLOCK_MARGIN)
            && dropped_at_block <= to)
            .then_some(reason)
    }

    async fn get_pending_user_operation_by_sender_nonce(
        &self,
        sender: Address,
        nonce: U256,
    ) -> EthResult<Option<RpcUserOperation>> {
        let uo = self
            .pool_server
            .get_op_by_id(UserOperationId { sender, nonce })
            .await
            .map_err(EthRpcError::from)?;

        Ok(uo.map(|uo| uo.uo.into()))
    }

    async fn send_sponsored_delegation(
        &self,
        auth: Eip7702Auth,
        valid_until: Option<u64>,
    ) -> EthResult<B256> {
        if !self.settings.sponsored_delegation_enabled {
            return Err(EthRpcError::InvalidParams(
                "sponsored delegation is not enabled on this node".to_string(),
            ));
        }

        if !self.chain_spec.eip7702_enabled {
            return Err(EthRpcError::InvalidParams(
                "EIP-7702 is not enabled on this chain".to_string(),
            ));
        }

        // Validate: chain ID must match.
        let expected_chain_id = U256::from(self.chain_spec.id);
        if auth.chain_id != expected_chain_id {
            Err(EthRpcError::InvalidParams(format!(
                "authorization chain_id {} does not match expected {}",
                auth.chain_id, expected_chain_id
            )))?;
        }

        // Validate: signature must be recoverable.
        let authority = auth.recover_authority().map_err(|e| {
            EthRpcError::InvalidParams(format!("invalid authorization signature: {e}"))
        })?;

        // A request for a delegation the builder already knows is a retry: its nonce has
        // normally been consumed by the original, so it must not be rejected as stale.
        let id = DelegationId::from_auth(&auth);
        let status = self
            .builder
            .get_delegation_status(id.clone())
            .await
            .map_err(|e| anyhow::anyhow!("builder error: {e:?}"))?;
        if matches!(status, DelegationStatus::Pending) {
            return Ok(id.into());
        }

        // A usable nonce on a delegation recorded as mined means the mined transaction may
        // have been reorged out; the builder confirms that and sends it again if so.
        let (latest, pending) = self.authority_nonces(authority).await?;
        // Some nodes report a pending count below the latest one.
        if !(latest..=pending.max(latest)).contains(&auth.nonce) {
            if matches!(status, DelegationStatus::Mined { .. }) {
                return Ok(id.into());
            }
            return Err(EthRpcError::InvalidParams(format!(
                "authorization nonce {} is not the account's current nonce (latest {latest}, pending {pending})",
                auth.nonce
            )));
        }

        let id = self
            .builder
            .send_sponsored_delegation(auth, valid_until)
            .await
            .map_err(|e| anyhow::anyhow!("builder error: {e:?}"))?;

        Ok(id.into())
    }

    /// Returns the (latest, pending) transaction count of `authority`.
    async fn authority_nonces(&self, authority: Address) -> EthResult<(u64, u64)> {
        Ok(future::try_join(
            self.evm_provider.get_transaction_count(authority, None),
            self.evm_provider.get_pending_transaction_count(authority),
        )
        .await
        .context("should get authority nonce")?)
    }

    async fn delegation_status(&self, delegation_id: B256) -> EthResult<RpcDelegationStatus> {
        let id = delegation_id.into();

        let status = self
            .builder
            .get_delegation_status(id)
            .await
            .map_err(|e| anyhow::anyhow!("builder error: {e:?}"))?;

        Ok(match status {
            DelegationStatus::Pending => RpcDelegationStatus::Pending,
            DelegationStatus::Mined { tx_hash } => RpcDelegationStatus::Mined { tx_hash },
            DelegationStatus::Unknown => RpcDelegationStatus::Unknown,
        })
    }

    #[instrument(skip_all)]
    async fn get_user_operation_gas_price(&self) -> EthResult<RpcUserOperationGasPrice> {
        // Get base fee, priority fee (with bundler overhead), and block number
        let estimate = self
            .fee_estimator
            .latest_fee_estimate()
            .await
            .context("should get fee estimate")?;
        let bundle_fees = GasFees {
            max_fee_per_gas: estimate
                .required_base_fee
                .saturating_add(estimate.required_priority_fee),
            max_priority_fee_per_gas: estimate.required_priority_fee,
        };

        // Convert to user operation fees (current required)
        let op_fees = self.fee_estimator.required_op_fees(bundle_fees);
        let priority_fee = op_fees.max_priority_fee_per_gas;

        // Calculate suggested priority fee with configured buffer
        let priority_multiplier =
            100u128.saturating_add(u128::from(self.settings.priority_fee_buffer_percent));
        let suggested_priority_fee = priority_fee
            .saturating_mul(priority_multiplier)
            .saturating_div(100);

        // Calculate suggested max fee with configured base fee buffer
        let base_fee_multiplier =
            100u128.saturating_add(u128::from(self.settings.base_fee_buffer_percent));
        let suggested_max_fee = estimate
            .required_base_fee
            .saturating_mul(base_fee_multiplier)
            .saturating_div(100)
            .saturating_add(suggested_priority_fee);

        Ok(RpcUserOperationGasPrice {
            priority_fee: U128::from(priority_fee),
            base_fee: U128::from(estimate.base_fee),
            block_number: U64::from(estimate.block_number),
            suggested: RpcSuggestedGasFees {
                max_priority_fee_per_gas: U128::from(suggested_priority_fee),
                max_fee_per_gas: U128::from(suggested_max_fee),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use alloy_eips::eip7702::Authorization;
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use rundler_provider::{MockEvmProvider, MockFeeEstimator, StateOverride, TransactionReceipt};
    use rundler_sim::GasEstimationError;
    use rundler_types::{
        EntryPointVersion, GasEstimate, UserOperationOptionalGas,
        builder::MockBuilder,
        pool::{DropReasonCode, DroppedOp, MockPool, PoolError},
        v0_6,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        eth::{EntryPointRoute, EntryPointRouterBuilder, EventProviderResult},
        types::{RpcAddress, RpcUserOperationByHash, RpcUserOperationReceipt, UOStatusEnum},
    };

    const EP: Address = Address::repeat_byte(0xee);

    /// Route whose only behavior is to report the op as mined or not
    struct FakeRoute {
        mined: Option<(RpcUserOperationByHash, RpcUserOperationReceipt)>,
    }

    #[async_trait]
    impl EntryPointRoute for FakeRoute {
        fn version(&self) -> EntryPointVersion {
            EntryPointVersion::V0_6
        }

        fn address(&self) -> Address {
            EP
        }

        async fn get_mined_by_hash(
            &self,
            _hash: B256,
            _block_options: ResolvedEventBlockOptions,
        ) -> EventProviderResult<Option<RpcUserOperationByHash>> {
            unimplemented!()
        }

        async fn get_mined_from_tx_receipt(
            &self,
            _uo_hash: B256,
            _tx_receipt: TransactionReceipt,
        ) -> EventProviderResult<Option<RpcUserOperationByHash>> {
            unimplemented!()
        }

        async fn get_receipt(
            &self,
            _hash: B256,
            _bundle_transaction: Option<B256>,
            _block_options: ResolvedEventBlockOptions,
        ) -> EventProviderResult<Option<RpcUserOperationReceipt>> {
            unimplemented!()
        }

        async fn get_receipt_from_tx_receipt(
            &self,
            _uo_hash: B256,
            _tx_receipt: TransactionReceipt,
        ) -> EventProviderResult<Option<RpcUserOperationReceipt>> {
            unimplemented!()
        }

        async fn get_mined_and_receipt(
            &self,
            _hash: B256,
            _bundle_transaction: Option<B256>,
            _block_options: ResolvedEventBlockOptions,
        ) -> EventProviderResult<Option<(RpcUserOperationByHash, RpcUserOperationReceipt)>>
        {
            Ok(self.mined.clone())
        }

        async fn estimate_gas(
            &self,
            _uo: UserOperationOptionalGas,
            _state_override: Option<StateOverride>,
        ) -> Result<GasEstimate, GasEstimationError> {
            unimplemented!()
        }

        async fn check_signature(&self, _uo: UserOperationVariant) -> anyhow::Result<bool> {
            unimplemented!()
        }
    }

    fn mined(hash: B256) -> (RpcUserOperationByHash, RpcUserOperationReceipt) {
        let uo: UserOperationVariant =
            v0_6::UserOperationBuilder::new(&ChainSpec::default(), Default::default())
                .build()
                .into();
        let tx_receipt: TransactionReceipt = serde_json::from_value(json!({
            "transactionHash": B256::ZERO,
            "transactionIndex": "0x0",
            "blockHash": B256::ZERO,
            "blockNumber": "0x1",
            "from": Address::ZERO,
            "to": EP,
            "gasUsed": "0x1",
            "cumulativeGasUsed": "0x1",
            "effectiveGasPrice": "0x1",
            "contractAddress": null,
            "logs": [],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "type": "0x2",
            "status": "0x1"
        }))
        .unwrap();
        (
            RpcUserOperationByHash {
                user_operation: uo.into(),
                entry_point: EP.into(),
                block_number: None,
                block_hash: None,
                transaction_hash: None,
            },
            RpcUserOperationReceipt {
                user_op_hash: hash,
                entry_point: EP.into(),
                sender: RpcAddress::from(Address::ZERO),
                nonce: U256::ZERO,
                paymaster: RpcAddress::from(Address::ZERO),
                actual_gas_cost: U256::ZERO,
                actual_gas_used: U128::ZERO,
                success: true,
                reason: String::new(),
                logs: vec![],
                receipt: tx_receipt,
                status: UOStatusEnum::Mined,
            },
        )
    }

    fn dropped_op() -> DroppedOp {
        DroppedOp {
            code: DropReasonCode::Replaced,
            message: Some("replaced by an operation with higher fees".to_string()),
            replaced_by: Some(B256::repeat_byte(2)),
            expired_at: None,
            entry_point: EP,
            dropped_at: 0x675890a1,
            dropped_at_block: Some(DROPPED_AT_BLOCK),
        }
    }

    const DROPPED_AT_BLOCK: u64 = 0x1922c5a;
    const HEAD: u64 = DROPPED_AT_BLOCK + 10;

    fn status_api(
        pool: MockPool,
        mined: Option<(RpcUserOperationByHash, RpcUserOperationReceipt)>,
    ) -> RundlerApi<MockPool, MockFeeEstimator, MockEvmProvider> {
        status_api_with_distances(pool, mined, None, None, vec![HEAD])
    }

    fn status_api_with_distances(
        pool: MockPool,
        mined: Option<(RpcUserOperationByHash, RpcUserOperationReceipt)>,
        event_block_distance: Option<u64>,
        event_block_distance_fallback: Option<u64>,
        // head returned by each lookup in turn; the last one repeats
        heads: Vec<u64>,
    ) -> RundlerApi<MockPool, MockFeeEstimator, MockEvmProvider> {
        let mut provider = MockEvmProvider::default();
        let mut lookups = 0;
        provider.expect_get_block_number().returning(move || {
            lookups += 1;
            Ok(heads[(lookups - 1).min(heads.len() - 1)])
        });
        let router = EntryPointRouterBuilder::default()
            .add_route(FakeRoute { mined })
            .event_block_distance(event_block_distance)
            .event_block_distance_fallback(event_block_distance_fallback)
            .build();
        RundlerApi::new(
            &ChainSpec::default(),
            router,
            pool,
            MockFeeEstimator::default(),
            provider,
            Arc::new(MockBuilder::default()),
            RundlerApiSettings::default(),
        )
    }

    fn pool_without_op() -> MockPool {
        let mut pool = MockPool::default();
        pool.expect_get_op_status().returning(|_| Ok(None));
        pool
    }

    async fn status_json(api: &RundlerApi<MockPool, MockFeeEstimator, MockEvmProvider>) -> Value {
        let status = api
            .get_user_operation_status(B256::repeat_byte(1), EventBlockOptions::default(), true)
            .await
            .unwrap();
        serde_json::to_value(status).unwrap()
    }

    #[tokio::test]
    async fn unknown_with_drop_record_returns_drop_reason() {
        let mut pool = pool_without_op();
        pool.expect_get_dropped_op()
            .returning(|_| Ok(Some(dropped_op())));

        let json = status_json(&status_api(pool, None)).await;
        assert_eq!(json["status"], "unknown");
        assert_eq!(
            json["dropReason"],
            json!({
                "code": "replaced",
                "message": "replaced by an operation with higher fees",
                "replacedBy": B256::repeat_byte(2),
                "droppedAt": "0x675890a1",
                "droppedAtBlock": "0x1922c5a",
            })
        );
    }

    #[tokio::test]
    async fn expiry_drop_reasons_carry_expired_at() {
        for (code, message, name) in [
            (
                DropReasonCode::ExpiredOnChain,
                "valid time range ended",
                "expiredOnChain",
            ),
            (
                DropReasonCode::ExpiredOffChain,
                "bundler sponsorship expired",
                "expiredOffChain",
            ),
        ] {
            let mut pool = pool_without_op();
            pool.expect_get_dropped_op().returning(move |_| {
                Ok(Some(DroppedOp {
                    code,
                    message: Some(message.to_string()),
                    replaced_by: None,
                    expired_at: Some(0x67588f00),
                    ..dropped_op()
                }))
            });

            let json = status_json(&status_api(pool, None)).await;
            assert_eq!(
                json["dropReason"],
                json!({
                    "code": name,
                    "message": message,
                    "expiredAt": "0x67588f00",
                    "droppedAt": "0x675890a1",
                    "droppedAtBlock": "0x1922c5a",
                })
            );
        }
    }

    #[tokio::test]
    async fn drop_reason_omits_missing_fields() {
        let mut pool = pool_without_op();
        pool.expect_get_dropped_op().returning(|_| {
            Ok(Some(DroppedOp {
                code: DropReasonCode::ExpiredOnChain,
                message: None,
                replaced_by: None,
                expired_at: None,
                entry_point: EP,
                dropped_at: 1,
                dropped_at_block: Some(DROPPED_AT_BLOCK),
            }))
        });

        let json = status_json(&status_api(pool, None)).await;
        assert_eq!(
            json["dropReason"],
            json!({"code": "expiredOnChain", "droppedAt": "0x1", "droppedAtBlock": "0x1922c5a"})
        );
    }

    struct Lookup {
        block_option: Option<FilterBlockOption>,
        event_block_distance: Option<u64>,
        event_block_distance_fallback: Option<u64>,
        max_block_range: Option<u64>,
        dropped_at_block: Option<u64>,
        heads: Vec<u64>,
    }

    impl Default for Lookup {
        fn default() -> Self {
            Self {
                block_option: None,
                event_block_distance: None,
                event_block_distance_fallback: None,
                max_block_range: None,
                dropped_at_block: Some(DROPPED_AT_BLOCK),
                heads: vec![HEAD],
            }
        }
    }

    fn range(from: u64, to: u64) -> Option<FilterBlockOption> {
        Some(FilterBlockOption::Range {
            from_block: Some(from.into()),
            to_block: Some(to.into()),
        })
    }

    async fn has_drop_reason(lookup: Lookup) -> bool {
        let mut pool = pool_without_op();
        pool.expect_get_dropped_op().returning(move |_| {
            Ok(Some(DroppedOp {
                dropped_at_block: lookup.dropped_at_block,
                ..dropped_op()
            }))
        });
        let api = status_api_with_distances(
            pool,
            None,
            lookup.event_block_distance,
            lookup.event_block_distance_fallback,
            lookup.heads,
        );
        let options = EventBlockOptions {
            block_option: lookup.block_option,
            max_block_range: lookup.max_block_range,
        };
        let status = api
            .get_user_operation_status(B256::repeat_byte(1), options, true)
            .await
            .unwrap();
        assert!(matches!(status.status, UserOperationStatusEnum::Unknown));
        status.drop_reason.is_some()
    }

    const EARLIEST_START: u64 = DROPPED_AT_BLOCK - DROP_REASON_BLOCK_MARGIN;

    /// Had the op been mined since the drop, a lookup over these blocks would have found it
    #[tokio::test]
    async fn drop_reason_returned_when_every_block_since_the_drop_was_searched() {
        assert!(has_drop_reason(Lookup::default()).await);
        assert!(
            has_drop_reason(Lookup {
                event_block_distance: Some(HEAD - EARLIEST_START),
                ..Default::default()
            })
            .await
        );
        assert!(
            has_drop_reason(Lookup {
                block_option: range(EARLIEST_START, HEAD),
                ..Default::default()
            })
            .await
        );
    }

    #[tokio::test]
    async fn no_drop_reason_when_the_drop_is_older_than_the_searched_range() {
        assert!(
            !has_drop_reason(Lookup {
                event_block_distance: Some(HEAD - EARLIEST_START - 1),
                ..Default::default()
            })
            .await
        );
        assert!(
            !has_drop_reason(Lookup {
                block_option: range(EARLIEST_START + 1, HEAD),
                ..Default::default()
            })
            .await
        );
    }

    #[tokio::test]
    async fn no_drop_reason_when_the_range_does_not_reach_the_head() {
        assert!(
            !has_drop_reason(Lookup {
                block_option: range(EARLIEST_START, HEAD - 1),
                ..Default::default()
            })
            .await
        );
        assert!(
            !has_drop_reason(Lookup {
                block_option: Some(FilterBlockOption::AtBlockHash(B256::repeat_byte(9))),
                ..Default::default()
            })
            .await
        );
    }

    #[tokio::test]
    async fn no_drop_reason_without_a_usable_dropped_at_block() {
        assert!(
            !has_drop_reason(Lookup {
                dropped_at_block: None,
                ..Default::default()
            })
            .await
        );
        // the drop is newer than anything the lookup searched
        assert!(
            !has_drop_reason(Lookup {
                dropped_at_block: Some(HEAD + 1),
                ..Default::default()
            })
            .await
        );
    }

    /// A block that lands while the mined lookup runs was not searched
    #[tokio::test]
    async fn no_drop_reason_when_the_head_moved_during_the_lookup() {
        // without a range the head is read once to resolve the window, then again
        assert!(
            !has_drop_reason(Lookup {
                heads: vec![HEAD, HEAD + 1],
                ..Default::default()
            })
            .await
        );
        // a numeric range needs no head to resolve
        assert!(
            !has_drop_reason(Lookup {
                block_option: range(EARLIEST_START, HEAD),
                heads: vec![HEAD + 1],
                ..Default::default()
            })
            .await
        );
    }

    /// The per-request maximum caps the fallback retry, as it does in the lookup
    #[tokio::test]
    async fn per_request_max_block_range_bounds_the_searched_range() {
        let fallback = Some(HEAD - EARLIEST_START + 100);
        assert!(
            has_drop_reason(Lookup {
                event_block_distance_fallback: fallback,
                max_block_range: Some(HEAD - EARLIEST_START),
                ..Default::default()
            })
            .await
        );
        assert!(
            !has_drop_reason(Lookup {
                event_block_distance_fallback: fallback,
                max_block_range: Some(HEAD - EARLIEST_START - 1),
                ..Default::default()
            })
            .await
        );
    }

    /// The lookup may have retried over the fallback distance without saying so
    #[tokio::test]
    async fn configured_fallback_distance_limits_the_searched_range() {
        assert!(
            has_drop_reason(Lookup {
                event_block_distance_fallback: Some(HEAD - EARLIEST_START),
                ..Default::default()
            })
            .await
        );
        assert!(
            !has_drop_reason(Lookup {
                event_block_distance_fallback: Some(HEAD - EARLIEST_START - 1),
                ..Default::default()
            })
            .await
        );
        // a caller-supplied range is never retried
        assert!(
            has_drop_reason(Lookup {
                block_option: range(EARLIEST_START, HEAD),
                event_block_distance_fallback: Some(1),
                ..Default::default()
            })
            .await
        );
    }

    /// Byte-identical to the response before drop reasons existed
    #[tokio::test]
    async fn unknown_without_drop_record_is_unchanged() {
        let mut pool = pool_without_op();
        pool.expect_get_dropped_op().returning(|_| Ok(None));

        let status = status_api(pool, None)
            .get_user_operation_status(B256::repeat_byte(1), EventBlockOptions::default(), true)
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_string(&status).unwrap(),
            r#"{"status":"unknown","receipt":null,"userOperation":null,"addedAtBlock":null,"validUntil":null,"validAfter":null,"pendingBundle":null}"#
        );
    }

    /// Without the opt-in the drop store is not queried and the response is the same
    /// as before drop reasons existed, even when a record exists
    #[tokio::test]
    async fn drop_reason_needs_the_opt_in_header() {
        const UNCHANGED: &str = r#"{"status":"unknown","receipt":null,"userOperation":null,"addedAtBlock":null,"validUntil":null,"validAfter":null,"pendingBundle":null}"#;
        let mut off = Extensions::new();
        off.insert(DropReasonOptIn(false));
        let mut on = Extensions::new();
        on.insert(DropReasonOptIn(true));

        for (ext, lookups) in [(Extensions::new(), 0), (off, 0), (on, 1)] {
            let mut pool = pool_without_op();
            pool.expect_get_dropped_op()
                .times(lookups)
                .returning(|_| Ok(Some(dropped_op())));
            let api = status_api(pool, None);
            let status =
                RundlerApiServer::get_user_operation_status(&api, &ext, B256::repeat_byte(1), None)
                    .await
                    .unwrap();
            let json = serde_json::to_string(&status).unwrap();
            assert_eq!(json != UNCHANGED, lookups == 1);
            assert_eq!(status.drop_reason.is_some(), lookups == 1);
        }
    }

    #[tokio::test]
    async fn mined_wins_over_stale_drop_record() {
        let hash = B256::repeat_byte(1);
        let mut pool = pool_without_op();
        // a stale record exists, but must not be consulted or returned
        pool.expect_get_dropped_op()
            .times(0)
            .returning(|_| Ok(Some(dropped_op())));

        let json = status_json(&status_api(pool, Some(mined(hash)))).await;
        assert_eq!(json["status"], "mined");
        assert!(json.get("dropReason").is_none());
    }

    #[tokio::test]
    async fn drop_store_error_returns_plain_unknown() {
        let mut pool = pool_without_op();
        pool.expect_get_dropped_op()
            .returning(|_| Err(PoolError::Other(anyhow::anyhow!("store down"))));

        let json = status_json(&status_api(pool, None)).await;
        assert_eq!(json["status"], "unknown");
        assert!(json.get("dropReason").is_none());
    }

    #[tokio::test]
    async fn drop_store_timeout_returns_plain_unknown() {
        let reason = lookup_drop_reason(
            B256::ZERO,
            std::future::pending(),
            Duration::from_millis(10),
            &RundlerApiMetrics::default(),
        )
        .await;
        assert_eq!(reason, None);
    }

    const CHAIN_ID: u64 = 1;
    const LATEST: u64 = 5;
    const PENDING: u64 = 7;

    fn signed_auth(signer: &PrivateKeySigner, nonce: u64) -> Eip7702Auth {
        let auth = Authorization {
            chain_id: U256::from(CHAIN_ID),
            address: Address::with_last_byte(0xAA),
            nonce,
        };
        let sig = signer.sign_hash_sync(&auth.signature_hash()).unwrap();
        auth.into_signed(sig).into()
    }

    fn api(
        authority: Address,
        pending: u64,
        status: DelegationStatus,
        builder_calls: usize,
    ) -> RundlerApi<MockPool, MockFeeEstimator, MockEvmProvider> {
        let chain_spec = ChainSpec {
            id: CHAIN_ID,
            eip7702_enabled: true,
            ..Default::default()
        };

        let mut provider = MockEvmProvider::new();
        provider
            .expect_get_transaction_count()
            .withf(move |a, b| *a == authority && b.is_none())
            .returning(|_, _| Ok(LATEST));
        provider
            .expect_get_pending_transaction_count()
            .withf(move |a| *a == authority)
            .returning(move |_| Ok(pending));

        let mut builder = MockBuilder::new();
        builder
            .expect_get_delegation_status()
            .returning(move |_| Ok(status.clone()));
        builder
            .expect_send_sponsored_delegation()
            .times(builder_calls)
            .returning(|auth, _| Ok(DelegationId::from_auth(&auth)));

        RundlerApi::new(
            &chain_spec,
            EntryPointRouterBuilder::default().build(),
            MockPool::new(),
            MockFeeEstimator::new(),
            provider,
            Arc::new(builder),
            RundlerApiSettings {
                sponsored_delegation_enabled: true,
                ..Default::default()
            },
        )
    }

    async fn send_with_status(
        nonce: u64,
        status: DelegationStatus,
        builder_calls: usize,
    ) -> EthResult<B256> {
        let signer = PrivateKeySigner::random();
        let api = api(signer.address(), PENDING, status, builder_calls);
        RundlerApi::send_sponsored_delegation(&api, signed_auth(&signer, nonce), None).await
    }

    async fn send(nonce: u64, builder_calls: usize) -> EthResult<B256> {
        send_with_status(nonce, DelegationStatus::Unknown, builder_calls).await
    }

    #[tokio::test]
    async fn delegation_with_stale_nonce_is_rejected() {
        let err = send(LATEST - 1, 0).await.unwrap_err();
        assert!(
            matches!(&err, EthRpcError::InvalidParams(m) if m.contains("latest 5, pending 7")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn delegation_with_future_nonce_is_rejected() {
        let err = send(PENDING + 1, 0).await.unwrap_err();
        assert!(matches!(err, EthRpcError::InvalidParams(_)), "{err:?}");
    }

    #[tokio::test]
    async fn delegation_with_latest_nonce_is_accepted() {
        send(LATEST, 1).await.unwrap();
    }

    #[tokio::test]
    async fn delegation_with_pending_nonce_is_accepted() {
        send(PENDING, 1).await.unwrap();
    }

    #[tokio::test]
    async fn retry_of_mined_delegation_returns_id_despite_consumed_nonce() {
        let tx_hash = B256::with_last_byte(1);
        let id = send_with_status(LATEST - 1, DelegationStatus::Mined { tx_hash }, 0)
            .await
            .unwrap();
        assert_ne!(id, B256::ZERO);
    }

    #[tokio::test]
    async fn retry_of_pending_delegation_returns_id_without_sending() {
        send_with_status(LATEST - 1, DelegationStatus::Pending, 0)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn retry_of_mined_delegation_with_usable_nonce_goes_to_builder() {
        let tx_hash = B256::with_last_byte(1);
        send_with_status(LATEST, DelegationStatus::Mined { tx_hash }, 1)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn delegation_accepts_latest_nonce_when_pending_count_lags() {
        let signer = PrivateKeySigner::random();
        let api = api(signer.address(), LATEST - 1, DelegationStatus::Unknown, 1);
        RundlerApi::send_sponsored_delegation(&api, signed_auth(&signer, LATEST), None)
            .await
            .unwrap();

        let api = self::api(signer.address(), LATEST - 1, DelegationStatus::Unknown, 0);
        let err =
            RundlerApi::send_sponsored_delegation(&api, signed_auth(&signer, LATEST + 1), None)
                .await
                .unwrap_err();
        assert!(matches!(err, EthRpcError::InvalidParams(_)), "{err:?}");
    }
}

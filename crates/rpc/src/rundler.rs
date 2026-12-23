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

use std::sync::Arc;

use alloy_primitives::{Address, B256, U64, U128, U256};
use anyhow::Context;
use async_trait::async_trait;
use futures_util::future;
use http::Extensions;
use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use rundler_provider::{EvmProvider, FeeEstimator};
use rundler_types::{
    GasFees, UserOperation, UserOperationId, UserOperationVariant,
    authorization::Eip7702Auth,
    builder::{Builder as BuilderT, DelegationId, DelegationStatus},
    chain::ChainSpec,
    pool::Pool,
};
use tracing::instrument;

use crate::{
    eth::{EntryPointRouter, EthResult, EthRpcError, EventBlockOptions, ResolvedEventBlockOptions},
    types::{
        MaxBlockRange, RpcBlockOption, RpcDelegationStatus, RpcMinedUserOperation,
        RpcSuggestedGasFees, RpcUserOperation, RpcUserOperationGasPrice, RpcUserOperationStatus,
        UOStatusEnum, UserOperationStatusEnum,
    },
    utils::{self, TryIntoRundlerType},
};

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
            RundlerApi::get_user_operation_status(self, uo_hash, block_options),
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
            || !uo.call_data().is_empty()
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
        })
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
    use mockall::predicate::eq;
    use rundler_provider::{MockEntryPointV0_6, MockEvmProvider, MockFeeEstimator};
    use rundler_sim::MockGasEstimator;
    use rundler_types::{
        EntryPointVersion, StakeInfo, ValidationOutput, ValidationReturnInfo,
        builder::MockBuilder,
        pool::MockPool,
        v0_6::{UserOperationBuilder, UserOperationRequiredFields},
    };
    use tokio::sync::Semaphore;

    use super::*;
    use crate::eth::{
        EntryPointRouteImpl, EntryPointRouterBuilder, MAX_CONCURRENT_TRACE_LOOKUPS,
        UserOperationEventProviderV0_6,
    };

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

    /// Requests a drop of the pooled operation with the same sender and nonce, using a validly
    /// signed operation that carries `call_data`.
    async fn drop_with_call_data(
        call_data: &'static [u8],
        pool_calls: usize,
        pool_hash: B256,
    ) -> EthResult<Option<B256>> {
        let chain_spec = ChainSpec::default();
        let entry_point = chain_spec.entry_point_address_v0_6;
        let uo = UserOperationBuilder::new(
            &chain_spec,
            UserOperationRequiredFields {
                call_data: call_data.into(),
                ..Default::default()
            },
        )
        .build();

        let mut ep = MockEntryPointV0_6::new();
        ep.expect_address().return_const(entry_point);
        ep.expect_version().return_const(EntryPointVersion::V0_6);
        ep.expect_simulate_validation().returning(|_, _| {
            Ok(Ok(ValidationOutput {
                return_info: ValidationReturnInfo::default(),
                sender_info: StakeInfo::default(),
                factory_info: StakeInfo::default(),
                paymaster_info: StakeInfo::default(),
                aggregator_info: None,
            }))
        });

        let mut pool = MockPool::new();
        pool.expect_remove_op_by_id()
            .with(eq(entry_point), eq(uo.id()))
            .times(pool_calls)
            .returning(move |_, _| Ok(Some(pool_hash)));

        let router = EntryPointRouterBuilder::default()
            .add_route(EntryPointRouteImpl::new(
                ep,
                MockGasEstimator::new(),
                UserOperationEventProviderV0_6::new(
                    chain_spec.clone(),
                    entry_point,
                    MockEvmProvider::new(),
                    None,
                    Arc::new(Semaphore::new(MAX_CONCURRENT_TRACE_LOOKUPS)),
                ),
            ))
            .build();
        let api = RundlerApi::new(
            &chain_spec,
            router,
            pool,
            MockFeeEstimator::new(),
            MockEvmProvider::new(),
            Arc::new(MockBuilder::new()),
            RundlerApiSettings::default(),
        );

        let uo = UserOperationVariant::from(uo);
        RundlerApi::drop_local_user_operation(&api, uo.into(), entry_point).await
    }

    #[tokio::test]
    async fn drop_with_empty_call_data_removes_the_operation() {
        let hash = B256::with_last_byte(1);
        let dropped = drop_with_call_data(&[], 1, hash).await.unwrap();
        assert_eq!(dropped, Some(hash));
    }

    #[tokio::test]
    async fn drop_with_call_data_is_rejected() {
        let err = drop_with_call_data(&[1], 0, B256::ZERO).await.unwrap_err();
        assert!(
            matches!(&err, EthRpcError::InvalidParams(m) if m.contains("callData")),
            "{err:?}"
        );
    }
}

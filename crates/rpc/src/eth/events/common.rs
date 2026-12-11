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

use std::{collections::VecDeque, marker::PhantomData, sync::Arc};

use alloy_consensus::Transaction;
use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolEvent;
use itertools::Itertools;
use rundler_provider::{
    EvmProvider, Filter, FilterBlockOption, GethDebugBuiltInTracerType, GethDebugTracerType,
    GethDebugTracingOptions, Log, TransactionReceipt,
};
use rundler_types::{
    UserOperation, UserOperationVariant, authorization::Eip7702Auth, chain::ChainSpec,
};
use rundler_utils::log::LogOnError;
use tokio::sync::Semaphore;
use tracing::instrument;

use super::{
    EventProviderError, EventProviderResult, ResolvedEventBlockOptions, UserOperationEventProvider,
};
use crate::types::{RpcUserOperationByHash, RpcUserOperationReceipt, UOStatusEnum};

/// The most user operation lookups that can trace transactions at once, across all entry
/// points. A lookup holds its trace in memory until it returns. The provider caps the size
/// of each trace.
pub(crate) const MAX_CONCURRENT_TRACE_LOOKUPS: usize = 2;

#[derive(Debug)]
pub(crate) struct UserOperationEventProviderImpl<P, F> {
    chain_spec: ChainSpec,
    entry_point_address: Address,
    provider: P,
    event_block_distance_fallback: Option<u64>,
    trace_lookups: Arc<Semaphore>,
    _f_type: PhantomData<F>,
}

pub(crate) trait EntryPointEvents: Send + Sync {
    type UO: UserOperation + Into<UserOperationVariant>;
    type UserOperationEvent: SolEvent;
    type UserOperationRevertReason: SolEvent;

    fn construct_receipt(
        event: Self::UserOperationEvent,
        entry_point: Address,
        logs: Vec<Log>,
        tx_receipt: TransactionReceipt,
    ) -> RpcUserOperationReceipt;

    fn get_user_operations_from_tx_data(
        to_address: Address,
        tx_data: Bytes,
        tx_auth_list: &[Eip7702Auth],
        chain_spec: &ChainSpec,
    ) -> Vec<Self::UO>;

    /// Returns the authorizations in `auth_list` that `get_user_operations_from_tx_data`
    /// needs for `sender`'s user operations.
    ///
    /// A lookup only returns the user operation of its event's sender. Decoding recovers
    /// the signer of every authorization it's given, and a trace search decodes every entry
    /// point call in the transaction, so a lookup recovers the signers once with this and
    /// decodes with what it returns.
    fn sender_auth_list(auth_list: Vec<Eip7702Auth>, sender: Address) -> Vec<Eip7702Auth>;

    fn before_execution_selector() -> B256;
}

#[async_trait::async_trait]
impl<P, E> UserOperationEventProvider for UserOperationEventProviderImpl<P, E>
where
    P: EvmProvider,
    E: EntryPointEvents,
{
    #[instrument(skip_all)]
    async fn get_mined_by_hash(
        &self,
        hash: B256,
        block_options: ResolvedEventBlockOptions,
    ) -> EventProviderResult<Option<RpcUserOperationByHash>> {
        // Get event associated with hash (need to check all entry point addresses associated with this API)
        let event = self
            .get_event_by_hash(hash, block_options)
            .await
            .log_on_error("should have successfully queried for user op events by hash")?;

        let Some(event) = event else { return Ok(None) };

        // If the event is found, get the TX and entry point
        let transaction_hash = event.transaction_hash.ok_or_else(|| {
            EventProviderError::LogProcessingError(format!(
                "event log for user operation {hash:?} missing transaction hash"
            ))
        })?;

        self.get_user_operation(hash, transaction_hash, &event)
            .await
            .log_on_error("should have successfully found user operation")
    }

    #[instrument(skip_all)]
    async fn get_mined_from_tx_receipt(
        &self,
        uo_hash: B256,
        tx_receipt: TransactionReceipt,
    ) -> EventProviderResult<Option<RpcUserOperationByHash>> {
        let Some(event) = self.get_event_from_tx_receipt(uo_hash, &tx_receipt) else {
            return Ok(None);
        };

        self.get_user_operation(uo_hash, tx_receipt.transaction_hash, event)
            .await
            .log_on_error("should have successfully found user operation")
    }

    #[instrument(skip_all)]
    async fn get_receipt(
        &self,
        hash: B256,
        block_options: ResolvedEventBlockOptions,
    ) -> EventProviderResult<Option<RpcUserOperationReceipt>> {
        let event = self
            .get_event_by_hash(hash, block_options)
            .await
            .log_on_error("should have successfully queried for user op events by hash")?;
        let Some(event) = event else { return Ok(None) };

        let tx_hash = event.transaction_hash.ok_or_else(|| {
            EventProviderError::LogProcessingError(format!(
                "event log for user operation {hash:?} missing transaction hash"
            ))
        })?;

        // get transaction receipt
        let tx_receipt = self
            .provider
            .get_transaction_receipt(tx_hash)
            .await?
            .ok_or_else(|| EventProviderError::ReceiptNotFound(tx_hash))?;

        self.construct_receipt(event, tx_receipt).map(Some)
    }

    #[instrument(skip_all)]
    async fn get_receipt_from_tx_receipt(
        &self,
        uo_hash: B256,
        tx_receipt: TransactionReceipt,
    ) -> EventProviderResult<Option<RpcUserOperationReceipt>> {
        let Some(event) = self.get_event_from_tx_receipt(uo_hash, &tx_receipt) else {
            return Ok(None);
        };

        self.construct_receipt(event.clone(), tx_receipt).map(Some)
    }

    #[instrument(skip_all)]
    async fn get_receipt_from_tx_hash(
        &self,
        uo_hash: B256,
        bundle_transaction: B256,
    ) -> EventProviderResult<Option<RpcUserOperationReceipt>> {
        let txn_receipt = self
            .provider
            .get_transaction_receipt(bundle_transaction)
            .await?
            .ok_or_else(|| EventProviderError::ReceiptNotFound(bundle_transaction))?;

        let receipt = self
            .get_receipt_from_tx_receipt(uo_hash, txn_receipt)
            .await?;
        if let Some(inner_receipt) = receipt {
            return Ok(Some(RpcUserOperationReceipt {
                status: UOStatusEnum::Preconfirmed,
                ..inner_receipt
            }));
        }
        return Ok(None);
    }

    #[instrument(skip(self, block_options))]
    async fn get_mined_and_receipt(
        &self,
        hash: B256,
        preconfirmed_bundle_transaction: Option<B256>,
        block_options: ResolvedEventBlockOptions,
    ) -> EventProviderResult<Option<(RpcUserOperationByHash, RpcUserOperationReceipt)>> {
        // Step 1: Get tx_hash (preconfirmed: passed in, pending: find event first)
        let (tx_hash, event_from_logs) = if let Some(bundle_tx) = preconfirmed_bundle_transaction {
            (bundle_tx, None)
        } else {
            let event = self
                .get_event_by_hash(hash, block_options)
                .await
                .log_on_error("should have successfully queried for user op events by hash")?;

            let Some(event) = event else {
                return Ok(None);
            };

            let tx_hash = event.transaction_hash.ok_or_else(|| {
                EventProviderError::LogProcessingError(format!(
                    "event log for user operation {hash:?} missing transaction hash"
                ))
            })?;

            (tx_hash, Some(event))
        };

        // Step 2: Fetch transaction and transaction receipt in parallel
        let tx_fut = self.provider.get_transaction_by_hash(tx_hash);
        let tx_receipt_fut = self.provider.get_transaction_receipt(tx_hash);

        let (tx_result, tx_receipt_result) =
            futures_util::future::join(tx_fut, tx_receipt_fut).await;

        let tx = tx_result?.ok_or_else(|| EventProviderError::TransactionNotFound(tx_hash))?;

        let tx_receipt =
            tx_receipt_result?.ok_or_else(|| EventProviderError::ReceiptNotFound(tx_hash))?;

        // Step 3: Get event (preconfirmed: from tx_receipt, pending: already have it)
        let event = if let Some(event) = event_from_logs {
            event
        } else {
            let event = self
                .get_event_from_tx_receipt(hash, &tx_receipt)
                .ok_or_else(|| EventProviderError::UserOpNotInReceipt {
                    uo_hash: hash,
                    tx_hash,
                })?;
            event.clone()
        };

        // Step 4: Shared logic - build receipt and user operation

        // Build receipt
        let event_ep_address = event.address();
        let sender = user_operation_sender(&event);
        let mut receipt = self.construct_receipt(event, tx_receipt)?;
        if preconfirmed_bundle_transaction.is_some() {
            receipt.status = UOStatusEnum::Preconfirmed;
        };

        // Build user operation
        let auth_list = E::sender_auth_list(
            rundler_provider::get_auth_list_from_transaction(&tx),
            sender,
        );

        // Return null if the tx isn't included in the block yet
        if tx.block_hash.is_none() && tx.block_number.is_none() {
            return Ok(None);
        }

        let to = tx.inner.to().ok_or_else(|| {
            EventProviderError::LogProcessingError(format!(
                "transaction {tx_hash:?} missing 'to' field"
            ))
        })?;

        let input = tx.input();

        let user_operation = if self.entry_point_address == to
            || self.chain_spec.known_proxy_addresses().contains(&to)
        {
            E::get_user_operations_from_tx_data(
                self.entry_point_address,
                input.clone(),
                &auth_list,
                &self.chain_spec,
            )
            .into_iter()
            .find(|op| op.hash() == hash)
            .ok_or_else(|| EventProviderError::UserOpNotInTransaction {
                uo_hash: hash,
                tx_hash,
            })?
        } else {
            tracing::debug!("Unknown entrypoint {to:?}, falling back to trace");
            self.trace_find_user_operation(tx_hash, hash, &auth_list)
                .await?
                .ok_or_else(|| EventProviderError::UserOpNotInTrace {
                    uo_hash: hash,
                    tx_hash,
                })?
        };

        let uo_by_hash = RpcUserOperationByHash {
            user_operation: user_operation.into().into(),
            entry_point: event_ep_address.into(),
            block_number: Some(tx.block_number.map(|n| U256::from(n)).unwrap_or_default()),
            block_hash: Some(tx.block_hash.unwrap_or_default()),
            transaction_hash: Some(tx_hash),
        };

        Ok(Some((uo_by_hash, receipt)))
    }
}

impl<P, E> UserOperationEventProviderImpl<P, E>
where
    P: EvmProvider,
    E: EntryPointEvents,
{
    /// `trace_lookups` limits how many lookups can trace transactions at once. Share one
    /// semaphore between all entry points.
    pub(crate) fn new(
        chain_spec: ChainSpec,
        entry_point_address: Address,
        provider: P,
        event_block_distance_fallback: Option<u64>,
        trace_lookups: Arc<Semaphore>,
    ) -> Self {
        Self {
            chain_spec,
            entry_point_address,
            provider,
            event_block_distance_fallback,
            trace_lookups,
            _f_type: PhantomData,
        }
    }

    #[instrument(skip_all)]
    async fn get_event_by_hash(
        &self,
        hash: B256,
        block_options: ResolvedEventBlockOptions,
    ) -> EventProviderResult<Option<Log>> {
        // The window was already resolved to concrete block numbers by the RPC handler
        // before fanning out to entry point routes.
        let block_option = block_options.block_option;

        match self.get_event_by_hash_at(hash, block_option).await {
            Ok(logs) => Ok(logs),
            Err(e) => {
                if let FilterBlockOption::Range {
                    from_block: Some(BlockNumberOrTag::Number(from_block)),
                    to_block: Some(BlockNumberOrTag::Number(to_block)),
                } = block_option
                    && !block_options.caller_supplied
                    && let Some(fallback_distance) = self.event_block_distance_fallback
                {
                    // The per-request override is a hard cap on the search window; the
                    // retry must not exceed it. The statically configured fallback is
                    // deliberately not capped by the static distance (operator's choice).
                    let fallback_distance = match block_options.max_block_range {
                        Some(max) => fallback_distance.min(max),
                        None => fallback_distance,
                    };
                    tracing::warn!(
                        "Error querying for event at from block {from_block:?} to block {to_block:?} falling back to a distance of {fallback_distance:?}. Error {e:?}"
                    );
                    return self
                        .get_event_by_hash_at(
                            hash,
                            FilterBlockOption::Range {
                                from_block: Some(
                                    (to_block.saturating_sub(fallback_distance)).into(),
                                ),
                                to_block: Some(to_block.into()),
                            },
                        )
                        .await;
                }
                Err(e)
            }
        }
    }

    #[instrument(skip_all)]
    async fn get_event_by_hash_at(
        &self,
        hash: B256,
        block_option: FilterBlockOption,
    ) -> EventProviderResult<Option<Log>> {
        let filter = Filter::new()
            .address(vec![self.entry_point_address])
            .event_signature(E::UserOperationEvent::SIGNATURE_HASH)
            .select(block_option)
            .topic1(hash);

        Ok(self.provider.get_logs(&filter).await?.into_iter().next())
    }

    #[instrument(skip(self, event))]
    async fn get_user_operation(
        &self,
        uo_hash: B256,
        tx_hash: B256,
        event: &Log,
    ) -> EventProviderResult<Option<RpcUserOperationByHash>> {
        let tx = self
            .provider
            .get_transaction_by_hash(tx_hash)
            .await?
            .ok_or_else(|| EventProviderError::TransactionNotFound(tx_hash))?;

        let auth_list = E::sender_auth_list(
            rundler_provider::get_auth_list_from_transaction(&tx),
            user_operation_sender(event),
        );

        // We should return null if the tx isn't included in the block yet
        if tx.block_hash.is_none() && tx.block_number.is_none() {
            return Ok(None);
        }
        let to = tx.inner.to().ok_or_else(|| {
            EventProviderError::LogProcessingError(format!(
                "transaction {tx_hash:?} missing 'to' field"
            ))
        })?;

        let input = tx.input();

        let user_operation = if self.entry_point_address == to
            || self.chain_spec.known_proxy_addresses().contains(&to)
        {
            E::get_user_operations_from_tx_data(
                self.entry_point_address,
                input.clone(),
                &auth_list,
                &self.chain_spec,
            )
            .into_iter()
            .find(|op| op.hash() == uo_hash)
            .ok_or_else(|| EventProviderError::UserOpNotInTransaction { uo_hash, tx_hash })?
        } else {
            tracing::debug!("Unknown entrypoint {to:?}, falling back to trace");
            self.trace_find_user_operation(tx_hash, uo_hash, &auth_list)
                .await?
                .ok_or_else(|| EventProviderError::UserOpNotInTrace { uo_hash, tx_hash })?
        };

        Ok(Some(RpcUserOperationByHash {
            user_operation: user_operation.into().into(),
            entry_point: event.address().into(),
            block_number: Some(tx.block_number.map(|n| U256::from(n)).unwrap_or_default()),
            block_hash: Some(tx.block_hash.unwrap_or_default()),
            transaction_hash: Some(tx_hash),
        }))
    }

    fn get_event_from_tx_receipt<'a>(
        &self,
        uo_hash: B256,
        tx_receipt: &'a TransactionReceipt,
    ) -> Option<&'a Log> {
        tx_receipt.inner.inner.logs().iter().find(|l| {
            l.address() == self.entry_point_address
                && l.topics().len() >= 2
                && l.topics()[0] == E::UserOperationEvent::SIGNATURE_HASH
                && l.topics()[1] == uo_hash
        })
    }

    fn construct_receipt(
        &self,
        event: Log,
        tx_receipt: TransactionReceipt,
    ) -> EventProviderResult<RpcUserOperationReceipt> {
        // filter receipt logs
        let filtered_logs = super::filter_receipt_logs_matching_user_op(
            self.entry_point_address,
            E::before_execution_selector(),
            &event,
            &tx_receipt,
        )?;

        // decode uo event
        let uo_event = self.decode_user_operation_event(event)?;

        Ok(E::construct_receipt(
            uo_event,
            self.entry_point_address,
            filtered_logs,
            tx_receipt,
        ))
    }

    fn decode_user_operation_event(&self, log: Log) -> EventProviderResult<E::UserOperationEvent> {
        log.log_decode::<E::UserOperationEvent>()
            .map(|l| l.inner.data)
            .map_err(|e| {
                EventProviderError::LogProcessingError(format!(
                    "failed to decode user operation event: {e:?}"
                ))
            })
    }

    /// This method takes a transaction hash and a user operation hash and returns the full user operation if it exists.
    /// This is meant to be used when a user operation event is found in the logs of a transaction, but the top level call
    /// wasn't to an entrypoint, so we need to trace the transaction to find the user operation by inspecting each call frame
    /// and returning the user operation that matches the hash.
    #[instrument(skip(self, auth_list))]
    async fn trace_find_user_operation(
        &self,
        tx_hash: B256,
        user_op_hash: B256,
        auth_list: &[Eip7702Auth],
    ) -> EventProviderResult<Option<E::UO>> {
        // Hold a permit until the trace is dropped, so only a few traces are in memory at once.
        let _permit = self
            .trace_lookups
            .acquire()
            .await
            .expect("semaphore should not be closed");

        // initial call wasn't to an entrypoint, so we need to trace the transaction to find the user operation
        let trace_options = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::CallTracer,
            )),
            ..Default::default()
        };
        let trace = self
            .provider
            .debug_trace_transaction_call(tx_hash, trace_options)
            .await?;

        // Breadth first search for the user operation in the trace. The queue holds each
        // frame's subcalls as one list, so queueing them moves the list instead of copying
        // each frame.
        let mut frame_queue = VecDeque::from([vec![trace].into_iter()]);

        while let Some(call_frames) = frame_queue.pop_front() {
            for call_frame in call_frames {
                // A failed frame's effects, including those of its subcalls, were rolled
                // back, so it can't hold the user operation that emitted the event. Check
                // `error` directly: `is_revert` only matches "execution reverted", which
                // misses frames that ran out of gas or failed in other ways.
                if call_frame.error.is_some() || call_frame.revert_reason.is_some() {
                    continue;
                }

                // check if the call is to an entrypoint, if not enqueue the child calls if
                // any. Only a CALL runs the entry point in its own context, so a
                // DELEGATECALL into its code can't emit its event.
                if call_frame.typ.eq_ignore_ascii_case("CALL")
                    && call_frame
                        .to
                        .is_some_and(|to| to == self.entry_point_address)
                {
                    // check if the user operation is in the call frame
                    if let Some(uo) = E::get_user_operations_from_tx_data(
                        self.entry_point_address,
                        call_frame.input,
                        auth_list,
                        &self.chain_spec,
                    )
                    .into_iter()
                    .find(|op| op.hash() == user_op_hash)
                    {
                        return Ok(Some(uo));
                    }
                } else {
                    frame_queue.push_back(call_frame.calls.into_iter());
                }
            }
        }

        Ok(None)
    }
}

/// Returns the sender of a `UserOperationEvent` log. Every entry point version indexes it
/// after the user operation hash.
fn user_operation_sender(event: &Log) -> Address {
    event
        .topics()
        .get(2)
        .map(|topic| Address::from_word(*topic))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::pin::pin;

    use alloy_consensus::{
        EthereumTxEnvelope, Receipt, Signed, TxEip4844Variant, TxEip7702, transaction::Recovered,
    };
    use alloy_eips::eip7702::{Authorization, SignedAuthorization};
    use alloy_primitives::{Log as PrimitiveLog, Signature};
    use alloy_rpc_types_eth::{
        Transaction as AlloyTransaction, TransactionReceipt as AlloyTransactionReceipt,
    };
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use alloy_sol_types::SolCall;
    use futures_util::FutureExt;
    use rundler_contracts::v0_7::{
        IEntryPoint::{BeforeExecution, UserOperationEvent, handleOpsCall},
        PackedUserOperation,
    };
    use rundler_provider::{
        AnyReceiptEnvelope, AnyTxEnvelope, GethDebugTracerCallFrame, MockEvmProvider,
        ReceiptWithBloom, Transaction as ProviderTransaction, WithOtherFields,
    };
    use rundler_types::{
        EntryPointVersion,
        v0_7::{EIP7702_INITCODE_MARKER, UserOperation as UserOperationV0_7, UserOperationBuilder},
    };

    use super::*;
    use crate::{
        eth::events::{v0_6::EntryPointFiltersV0_6, v0_7::EntryPointFiltersV0_7},
        types::RpcUserOperation,
    };

    /// A successful `handleOps` call frame with one op, and that op's hash.
    fn handle_ops_frame(chain_spec: &ChainSpec) -> (GethDebugTracerCallFrame, B256) {
        let packed = PackedUserOperation {
            sender: Address::repeat_byte(1),
            ..Default::default()
        };
        let hash = UserOperationBuilder::from_packed(
            packed.clone(),
            chain_spec,
            EntryPointVersion::V0_7,
            None,
        )
        .unwrap()
        .build()
        .hash();
        let input = handleOpsCall {
            ops: vec![packed],
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        let frame = GethDebugTracerCallFrame {
            typ: "CALL".to_string(),
            to: Some(chain_spec.entry_point_address_v0_7),
            input: Bytes::from(input),
            ..Default::default()
        };
        (frame, hash)
    }

    /// A transaction's top-level call to a contract that makes `calls`.
    fn wrapper_frame(calls: Vec<GethDebugTracerCallFrame>) -> GethDebugTracerCallFrame {
        GethDebugTracerCallFrame {
            to: Some(Address::repeat_byte(0xaa)),
            calls,
            ..Default::default()
        }
    }

    /// An event provider whose node returns `trace` for every transaction.
    fn trace_events(
        chain_spec: &ChainSpec,
        trace: GethDebugTracerCallFrame,
        trace_lookups: Arc<Semaphore>,
    ) -> UserOperationEventProviderImpl<MockEvmProvider, EntryPointFiltersV0_7> {
        let mut provider = MockEvmProvider::new();
        provider
            .expect_debug_trace_transaction_call()
            .returning(move |_, _| Ok(trace.clone()));
        UserOperationEventProviderImpl::new(
            chain_spec.clone(),
            chain_spec.entry_point_address_v0_7,
            provider,
            None,
            trace_lookups,
        )
    }

    async fn find_in_trace(
        chain_spec: &ChainSpec,
        trace: GethDebugTracerCallFrame,
        user_op_hash: B256,
    ) -> Option<UserOperationV0_7> {
        let trace_lookups = Arc::new(Semaphore::new(MAX_CONCURRENT_TRACE_LOOKUPS));
        trace_events(chain_spec, trace, trace_lookups)
            .trace_find_user_operation(B256::ZERO, user_op_hash, &[])
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn trace_find_user_operation_finds_op_in_successful_frame() {
        let chain_spec = ChainSpec::default();
        let (frame, hash) = handle_ops_frame(&chain_spec);

        let found = find_in_trace(&chain_spec, wrapper_frame(vec![frame]), hash).await;
        assert_eq!(found.map(|op| op.hash()), Some(hash));
    }

    #[tokio::test]
    async fn trace_find_user_operation_finds_op_in_lowercase_call_frame() {
        let chain_spec = ChainSpec::default();
        let (frame, hash) = handle_ops_frame(&chain_spec);
        let lowercase = GethDebugTracerCallFrame {
            typ: "call".to_string(),
            ..frame
        };

        let found = find_in_trace(&chain_spec, wrapper_frame(vec![lowercase]), hash).await;
        assert_eq!(found.map(|op| op.hash()), Some(hash));
    }

    #[tokio::test]
    async fn trace_find_user_operation_skips_failed_frames() {
        let chain_spec = ChainSpec::default();
        let (frame, hash) = handle_ops_frame(&chain_spec);

        for error in ["execution reverted", "out of gas"] {
            let failed = GethDebugTracerCallFrame {
                error: Some(error.to_string()),
                ..frame.clone()
            };
            let found = find_in_trace(&chain_spec, wrapper_frame(vec![failed]), hash).await;
            assert!(found.is_none(), "decoded a frame that failed with {error}");
        }
    }

    #[tokio::test]
    async fn trace_find_user_operation_skips_delegatecalls_into_the_entry_point() {
        let chain_spec = ChainSpec::default();
        let (frame, hash) = handle_ops_frame(&chain_spec);
        let delegatecall = GethDebugTracerCallFrame {
            typ: "DELEGATECALL".to_string(),
            ..frame
        };

        let found = find_in_trace(&chain_spec, wrapper_frame(vec![delegatecall]), hash).await;
        assert!(found.is_none());
    }

    #[tokio::test]
    async fn trace_find_user_operation_skips_subcalls_of_failed_frames() {
        let chain_spec = ChainSpec::default();
        let (frame, hash) = handle_ops_frame(&chain_spec);
        // The entry point call itself succeeded, but its caller then ran out of gas.
        let failed_caller = GethDebugTracerCallFrame {
            to: Some(Address::repeat_byte(0xbb)),
            error: Some("out of gas".to_string()),
            calls: vec![frame],
            ..Default::default()
        };

        let found = find_in_trace(&chain_spec, wrapper_frame(vec![failed_caller]), hash).await;
        assert!(found.is_none());
    }

    #[tokio::test]
    async fn trace_find_user_operation_searches_past_other_frames() {
        let chain_spec = ChainSpec::default();
        let (frame, hash) = handle_ops_frame(&chain_spec);
        let failed = GethDebugTracerCallFrame {
            to: Some(Address::repeat_byte(0xbb)),
            error: Some("out of gas".to_string()),
            ..Default::default()
        };
        let other = GethDebugTracerCallFrame {
            to: Some(Address::repeat_byte(0xbb)),
            ..Default::default()
        };
        let caller = GethDebugTracerCallFrame {
            to: Some(Address::repeat_byte(0xbb)),
            calls: vec![other.clone(), frame],
            ..Default::default()
        };
        // The op is in the last subcall of the last subcall, after a failed frame and
        // frames that don't hold it.
        let trace = wrapper_frame(vec![failed, other, caller]);

        let found = find_in_trace(&chain_spec, trace, hash).await;
        assert_eq!(found.map(|op| op.hash()), Some(hash));
    }

    #[tokio::test]
    async fn trace_find_user_operation_waits_for_a_trace_lookup_permit() {
        let chain_spec = ChainSpec::default();
        let (frame, hash) = handle_ops_frame(&chain_spec);
        let trace_lookups = Arc::new(Semaphore::new(1));
        let events = trace_events(
            &chain_spec,
            wrapper_frame(vec![frame]),
            trace_lookups.clone(),
        );

        let held = trace_lookups.try_acquire().unwrap();
        let mut lookup = pin!(events.trace_find_user_operation(B256::ZERO, hash, &[]));
        // The node answers at once, so the lookup could only be pending on the permit.
        assert!(lookup.as_mut().now_or_never().is_none());

        drop(held);
        let found = lookup.await.unwrap();
        assert_eq!(found.map(|op| op.hash()), Some(hash));
        // The lookup returns its permit when it finishes.
        assert_eq!(trace_lookups.available_permits(), 1);
    }

    /// An authorization of `delegate` signed with the private key `key`, and its signer.
    fn signed_auth(key: u8, delegate: Address) -> (Eip7702Auth, Address) {
        let signer = PrivateKeySigner::from_bytes(&B256::with_last_byte(key)).unwrap();
        let auth = Authorization {
            chain_id: U256::from(1),
            address: delegate,
            nonce: 0,
        };
        let signature = signer.sign_hash_sync(&auth.signature_hash()).unwrap();
        (
            Eip7702Auth::from(auth.into_signed(signature)),
            signer.address(),
        )
    }

    #[test]
    fn sender_auth_list_keeps_the_first_authorization_the_sender_signed() {
        let (other, _) = signed_auth(2, Address::repeat_byte(0x22));
        let (first, sender) = signed_auth(1, Address::repeat_byte(0x11));
        let (second, _) = signed_auth(1, Address::repeat_byte(0x33));
        let auth_list = vec![other, first.clone(), second];

        assert_eq!(
            EntryPointFiltersV0_7::sender_auth_list(auth_list.clone(), sender),
            vec![first]
        );
        assert!(
            EntryPointFiltersV0_7::sender_auth_list(auth_list.clone(), Address::repeat_byte(9))
                .is_empty()
        );
        assert!(EntryPointFiltersV0_6::sender_auth_list(auth_list, sender).is_empty());
    }

    /// A log of `event`, emitted by `address`.
    fn event_log(address: Address, event: impl SolEvent) -> Log {
        Log {
            inner: PrimitiveLog {
                address,
                data: event.encode_log_data(),
            },
            ..Default::default()
        }
    }

    fn user_operation_event(hash: B256, sender: Address) -> UserOperationEvent {
        UserOperationEvent {
            userOpHash: hash,
            sender,
            paymaster: Address::repeat_byte(3),
            nonce: U256::from(4),
            success: true,
            actualGasCost: U256::from(5),
            actualGasUsed: U256::from(6),
        }
    }

    fn receipt_with_logs(logs: Vec<Log>) -> TransactionReceipt {
        WithOtherFields::new(AlloyTransactionReceipt {
            inner: AnyReceiptEnvelope {
                inner: ReceiptWithBloom {
                    receipt: Receipt {
                        logs,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                r#type: 2,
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
            to: None,
            contract_address: None,
        })
    }

    /// A mined EIP-7702 transaction with hash `hash` that calls `to` with `input`.
    fn eip7702_transaction(
        hash: B256,
        to: Address,
        input: Vec<u8>,
        auth_list: Vec<Eip7702Auth>,
    ) -> ProviderTransaction {
        let tx = TxEip7702 {
            to,
            input: input.into(),
            authorization_list: auth_list
                .into_iter()
                .map(SignedAuthorization::from)
                .collect(),
            ..Default::default()
        };
        let envelope: EthereumTxEnvelope<TxEip4844Variant> =
            Signed::new_unchecked(tx, Signature::test_signature(), hash).into();
        WithOtherFields::new(AlloyTransaction {
            inner: Recovered::new_unchecked(AnyTxEnvelope::Ethereum(envelope), Address::ZERO),
            block_hash: Some(B256::repeat_byte(0xbb)),
            block_number: Some(1),
            transaction_index: None,
            effective_gas_price: None,
        })
        .into()
    }

    #[test]
    fn user_operation_sender_reads_the_event_sender() {
        let log = event_log(
            Address::repeat_byte(7),
            user_operation_event(B256::repeat_byte(1), Address::repeat_byte(2)),
        );
        assert_eq!(user_operation_sender(&log), Address::repeat_byte(2));
    }

    #[test]
    fn get_event_from_tx_receipt_only_accepts_entry_point_events() {
        let chain_spec = ChainSpec::default();
        let entry_point = chain_spec.entry_point_address_v0_7;
        let events = UserOperationEventProviderImpl::<_, EntryPointFiltersV0_7>::new(
            chain_spec,
            entry_point,
            MockEvmProvider::new(),
            None,
            Arc::new(Semaphore::new(MAX_CONCURRENT_TRACE_LOOKUPS)),
        );
        let hash = B256::repeat_byte(1);
        let other = event_log(
            Address::repeat_byte(0xaa),
            user_operation_event(hash, Address::repeat_byte(2)),
        );
        let real = event_log(
            entry_point,
            user_operation_event(hash, Address::repeat_byte(3)),
        );

        let receipt = receipt_with_logs(vec![other.clone()]);
        assert_eq!(events.get_event_from_tx_receipt(hash, &receipt), None);
        // An event from another contract doesn't hide the entry point's event.
        let receipt = receipt_with_logs(vec![other, real.clone()]);
        assert_eq!(
            events.get_event_from_tx_receipt(hash, &receipt),
            Some(&real)
        );
    }

    #[tokio::test]
    async fn lookups_give_a_v0_8_op_its_senders_authorization() {
        // The hash of a v0.8 op from an EIP-7702 account covers the account's delegation,
        // so a lookup only finds the op if it decodes with the sender's authorization.
        let chain_spec = ChainSpec::default();
        let entry_point = chain_spec.entry_point_address_v0_8;
        let (other, _) = signed_auth(2, Address::repeat_byte(0x22));
        let (auth, sender) = signed_auth(1, Address::repeat_byte(0x11));
        let packed = PackedUserOperation {
            sender,
            initCode: Bytes::copy_from_slice(&EIP7702_INITCODE_MARKER),
            ..Default::default()
        };
        let op = UserOperationBuilder::from_packed(
            packed.clone(),
            &chain_spec,
            EntryPointVersion::V0_8,
            Some(auth.clone()),
        )
        .unwrap()
        .build();
        let hash = op.hash();
        let expected = RpcUserOperation::from(UserOperationVariant::from(op));

        let tx_hash = B256::repeat_byte(0xcc);
        let input = handleOpsCall {
            ops: vec![packed],
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        let event = event_log(entry_point, user_operation_event(hash, sender));
        let receipt = receipt_with_logs(vec![
            event_log(entry_point, BeforeExecution {}),
            event.clone(),
        ]);
        // The traces of a transaction that calls the entry point, and of one that calls
        // another contract that calls it. Lookups decode the first transaction's input, and
        // search the second transaction's trace.
        let entry_point_call = GethDebugTracerCallFrame {
            typ: "CALL".to_string(),
            to: Some(entry_point),
            input: Bytes::from(input),
            ..Default::default()
        };
        for trace in [
            entry_point_call.clone(),
            wrapper_frame(vec![entry_point_call]),
        ] {
            // A trace's top call frame is the transaction's own call.
            let tx = eip7702_transaction(
                tx_hash,
                trace.to.unwrap(),
                trace.input.to_vec(),
                vec![other.clone(), auth.clone()],
            );
            let receipt = receipt.clone();
            let mut provider = MockEvmProvider::new();
            provider
                .expect_get_transaction_by_hash()
                .returning(move |_| Ok(Some(tx.clone())));
            provider
                .expect_get_transaction_receipt()
                .returning(move |_| Ok(Some(receipt.clone())));
            provider
                .expect_debug_trace_transaction_call()
                .returning(move |_, _| Ok(trace.clone()));
            let events = UserOperationEventProviderImpl::<_, EntryPointFiltersV0_7>::new(
                chain_spec.clone(),
                entry_point,
                provider,
                None,
                Arc::new(Semaphore::new(MAX_CONCURRENT_TRACE_LOOKUPS)),
            );

            let found = events
                .get_user_operation(hash, tx_hash, &event)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.user_operation, expected);

            let block_options = ResolvedEventBlockOptions {
                block_option: FilterBlockOption::default(),
                caller_supplied: false,
                max_block_range: None,
            };
            let (found, _) = events
                .get_mined_and_receipt(hash, Some(tx_hash), block_options)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.user_operation, expected);
        }
    }
}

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

//! Trait for interacting with chain data and contracts.

use std::fmt::Display;

use alloy_primitives::{Address, B256, Bytes, TxHash, U256};
use rundler_types::ExpectedStorage;

use crate::{
    Block, BlockId, BlockNumberOrTag, FeeHistory, Filter, GasUsedResult, GethDebugTracerCallFrame,
    GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace, Log, ProviderResult, RpcRecv,
    RpcSend, SimulationTransactionRequest, StateOverride, Transaction, TransactionReceipt,
    TransactionRequest,
};

/// An EVM call, a subset of a transaction that is not meant to be executed onchain, but
/// can be simulated via an eth_call, debug_traceCall, or similar.
#[derive(Debug, Clone)]
pub struct EvmCall {
    /// The address to call
    pub to: Address,
    /// Call data
    pub data: Bytes,
    /// Call value
    pub value: U256,
    /// State overrides
    pub state_override: StateOverride,
}

impl Display for EvmCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "to: {:?}, data: {:?}, value: {:?}, state_override: {:?} ",
            self.to, self.data, self.value, self.state_override
        )
    }
}

/// Trait for interacting with chain data and contracts.
#[async_trait::async_trait]
#[auto_impl::auto_impl(&, &mut, Rc, Arc, Box)]
pub trait EvmProvider: Send + Sync {
    /// Make an arbitrary JSON RPC request to the provider
    async fn request<P, R>(&self, method: &'static str, params: P) -> ProviderResult<R>
    where
        P: RpcSend + 'static,
        R: RpcRecv;

    /// Get fee history given a number of blocks and reward percentiles
    async fn fee_history(
        &self,
        block_count: u64,
        block_number: BlockNumberOrTag,
        reward_percentiles: &[f64],
    ) -> ProviderResult<FeeHistory>;

    /// Simulate a transaction via an eth_call
    async fn call(
        &self,
        tx: TransactionRequest,
        block: Option<BlockId>,
        state_overrides: Option<StateOverride>,
    ) -> ProviderResult<Bytes>;

    /// Send a raw transaction
    async fn send_raw_transaction(&self, tx: Bytes) -> ProviderResult<TxHash>;

    /// Send a raw transaction with conditional execution
    async fn send_raw_transaction_conditional(
        &self,
        tx: Bytes,
        expected_storage: &ExpectedStorage,
    ) -> ProviderResult<TxHash>;

    /// Get the current block number
    async fn get_block_number(&self) -> ProviderResult<u64>;

    /// Get a block by its hash or number. Only includes transaction hashes.
    async fn get_block(&self, block_id: BlockId) -> ProviderResult<Option<Block>>;

    /// Get a full block by its hash or number. Includes full transactions.
    async fn get_full_block(&self, block_id: BlockId) -> ProviderResult<Option<Block>>;

    /// Get the balance of an address
    async fn get_balance(&self, address: Address, block: Option<BlockId>) -> ProviderResult<U256>;

    /// Get transaction by hash
    async fn get_transaction_by_hash(&self, tx: TxHash) -> ProviderResult<Option<Transaction>>;

    /// Get transaction receipt by hash
    async fn get_transaction_receipt(
        &self,
        tx: TxHash,
    ) -> ProviderResult<Option<TransactionReceipt>>;

    /// Traces a transaction with the call tracer that `trace_options` selects, and returns
    /// its top call frame.
    ///
    /// Parsing the response straight into a call frame takes less memory than parsing a
    /// `GethTrace`, which serde can only match to one of its variants after buffering every
    /// frame.
    async fn debug_trace_transaction_call(
        &self,
        tx_hash: TxHash,
        trace_options: GethDebugTracingOptions,
    ) -> ProviderResult<GethDebugTracerCallFrame>;

    /// Debug trace a call
    async fn debug_trace_call(
        &self,
        tx: SimulationTransactionRequest,
        block_id: Option<BlockId>,
        trace_options: GethDebugTracingCallOptions,
    ) -> ProviderResult<GethTrace>;

    /// Get the latest block hash, number and timestamp
    async fn get_latest_block_hash_number_and_timestamp(&self) -> ProviderResult<(B256, u64, u64)>;

    /// Get the pending block hash and number
    async fn get_pending_block_hash_and_number(&self) -> ProviderResult<(B256, u64)>;

    /// Get the base fee per gas of the pending block
    async fn get_pending_base_fee(&self) -> ProviderResult<u128>;

    /// Get the max fee per gas as reported by the node's RPC
    async fn get_max_priority_fee(&self) -> ProviderResult<u128>;

    /// Get the code at an address
    async fn get_code(&self, address: Address, block: Option<BlockId>) -> ProviderResult<Bytes>;

    /// Get the nonce/transaction count of an address, at `block` or the latest block if `None`
    async fn get_transaction_count(
        &self,
        address: Address,
        block: Option<BlockId>,
    ) -> ProviderResult<u64>;

    /// Get the pending transaction count for an address
    async fn get_pending_transaction_count(&self, address: Address) -> ProviderResult<u64>;

    /// Get the logs matching a filter
    async fn get_logs(&self, filter: &Filter) -> ProviderResult<Vec<Log>>;

    /// Measures the gas used by a call to target with value and data.
    async fn get_gas_used(&self, call: EvmCall) -> ProviderResult<GasUsedResult>;

    /// Get the storage values at a given address and slots
    async fn batch_get_storage_at(
        &self,
        address: Address,
        slots: Vec<B256>,
    ) -> ProviderResult<Vec<B256>>;

    /// Hashes together the code from all the provided addresses. The order of the input addresses does
    /// not matter
    async fn get_code_hash(
        &self,
        addresses: Vec<Address>,
        block: Option<BlockId>,
    ) -> ProviderResult<B256>;

    /// Get the balances of multiple addresses
    async fn get_balances(&self, addresses: Vec<Address>) -> ProviderResult<Vec<(Address, U256)>>;
}

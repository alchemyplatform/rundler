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

use alloy_consensus::{TxEnvelope, TypedTransaction, transaction::SignableTransaction};
use alloy_primitives::{Address, Bytes, Signature, U256, address};
use alloy_provider::network::TransactionBuilder7702;
use alloy_rlp::Encodable;
use alloy_rpc_types_eth::TransactionRequest;
use alloy_sol_types::{
    SolCall,
    abi::{self, Decoder, Token},
};
use rundler_types::{authorization::Eip7702Auth, chain::ChainSpec, da::DAGasOracleType};
use tracing::debug;

use crate::SimulationTransactionRequest;

pub(crate) mod v0_6;
pub(crate) mod v0_7;

/// Admission checks execution validity; DA affordability is checked separately.
/// Nitro can omit posting charges for both eth_call and debug_traceCall, so a
/// sponsored operation with zero PVG still has the full verification gas budget.
/// See OffchainLabs/go-ethereum internal/ethapi/transaction_args.go and
/// OffchainLabs/nitro arbos/tx_processor.go (GasChargingHook).
fn validation_simulation_request(
    mut tx: SimulationTransactionRequest,
    chain_spec: &ChainSpec,
    max_verification_gas: u64,
) -> SimulationTransactionRequest {
    if matches!(
        chain_spec.da_gas_oracle_type,
        DAGasOracleType::ArbitrumNitro | DAGasOracleType::CachedNitro
    ) {
        tx.gas = Some(max_verification_gas);
        tx.other.insert("skipL1Charging".to_string(), true.into());
    }
    tx
}

/// Returns true if an `eth_call` error means the node rejected the call before
/// execution because its fee caps were below the base fee.
pub(crate) fn is_base_fee_too_low(message: &str) -> bool {
    // Geth: https://github.com/ethereum/go-ethereum/blob/master/core/error.go `ErrFeeCapTooLow`
    // Reth: https://github.com/paradigmxyz/reth/blob/main/crates/rpc/rpc-eth-types/src/error/mod.rs
    let lowercase_message = message.to_lowercase();
    lowercase_message.contains("max fee per gas less than block base fee")
        || lowercase_message.contains("fee cap less than block base fee")
}

/// Returns true if `calldata` calls `handleOps` or `handleAggregatedOps` and doesn't decode
/// to much more data than it contains. Returns false for calls to any other function, so
/// they are never decoded.
///
/// Decoding copies each dynamic `bytes` field into its own buffer. Encoders write each
/// value once, but the ABI lets many offsets point at the same region, and the decoder
/// copies that region once per offset. Bundle calldata is read from arbitrary mined
/// transactions and traces, so check its canonical size on the borrowed token tree
/// before decoding. That check copies nothing.
///
/// The token tree still holds a token per user operation. Aliased `handleAggregatedOps`
/// groups multiply the number of operations, so count those first.
fn handle_ops_calldata_is_compact<HandleOps: SolCall, HandleAggregatedOps: SolCall>(
    calldata: &[u8],
) -> bool {
    let Some((selector, args)) = calldata.split_first_chunk::<4>() else {
        return false;
    };
    if *selector == HandleOps::SELECTOR {
        abi_args_are_compact::<HandleOps>(args)
    } else if *selector == HandleAggregatedOps::SELECTOR {
        aggregated_op_count_fits::<HandleAggregatedOps>(args)
            && abi_args_are_compact::<HandleAggregatedOps>(args)
    } else {
        false
    }
}

/// Returns true if `args` decode as the arguments of `C` and are at least two thirds as
/// long as their canonical encoding.
///
/// The canonical encoding pads each `bytes` value to whole words. Encoders can leave
/// padding out, for example after the last value, and the decoder doesn't need it. A
/// value's padding is less than a third of what the value takes with its offset and
/// length words, so calldata without any padding still passes. Aliased offsets make the
/// canonical encoding many times longer than the calldata.
fn abi_args_are_compact<C: SolCall>(args: &[u8]) -> bool {
    let Ok(token) = abi::decode_sequence::<C::Token<'_>>(args) else {
        return false;
    };
    // An argument list has no offset word of its own. Its canonical size is the tuple's
    // tail if the tuple is dynamic, or its head if it is static.
    let words = if <C::Token<'_> as Token<'_>>::DYNAMIC {
        token.tail_words()
    } else {
        token.head_words()
    };
    let canonical_len = words.saturating_mul(32);
    let len = args.len();
    if canonical_len > len.saturating_add(len / 2) {
        let signature = C::SIGNATURE;
        debug!("not decoding {signature} calldata: {len} bytes would decode to {canonical_len}");
        return false;
    }
    true
}

/// Returns false if the `handleAggregatedOps` arguments in `args` list more user
/// operations than they have room for.
///
/// When groups point at the same encoded group, the number of operations grows with the
/// product of the group and operation counts, while the calldata only grows with their
/// sum. Each operation takes at least ten words of canonical encoding, so calldata that
/// lists more than `args.len() / 32` of them would fail `abi_args_are_compact` anyway.
fn aggregated_op_count_fits<C: SolCall>(args: &[u8]) -> bool {
    let len = args.len();
    let max_ops = len / 32;
    match count_aggregated_ops(args, max_ops) {
        Some(num_ops) if num_ops <= max_ops => true,
        Some(_) => {
            let signature = C::SIGNATURE;
            debug!(
                "not decoding {signature} calldata: {len} bytes list more than {max_ops} user operations"
            );
            false
        }
        // The decoder would fail on it too.
        None => false,
    }
}

/// Counts the user operations in `handleAggregatedOps` arguments by following the same
/// offsets the decoder does, without decoding the operations. Stops once the count passes
/// `limit`. Returns `None` if an offset or length can't be read.
fn count_aggregated_ops(args: &[u8], limit: usize) -> Option<usize> {
    let mut args = Decoder::new(args);
    let mut groups = args.take_indirection().ok()?;
    let num_groups = groups.take_offset().ok()?;
    let mut groups = groups.raw_child().ok()?;
    let mut num_ops: usize = 0;
    for _ in 0..num_groups {
        let mut group = groups.take_indirection().ok()?;
        // `userOps` is the group's first field.
        let mut user_ops = group.take_indirection().ok()?;
        num_ops = num_ops.saturating_add(user_ops.take_offset().ok()?);
        if num_ops > limit {
            break;
        }
    }
    Some(num_ops)
}

fn max_bundle_transaction_data(
    to_address: Address,
    data: Bytes,
    gas_price: u128,
    au: Option<&Eip7702Auth>,
) -> Bytes {
    // Fill in max values for unknown or varying fields
    let gas_price_ceil = gas_price.next_power_of_two() - 1; // max out bits of gas price, assume same power of 2
    let gas_limit = 0xffffffff; // 4 bytes
    let nonce = 0xffffffff; // 4 bytes
    let chain_id = 0xffffffff; // 4 bytes

    let mut tx = TransactionRequest::default()
        .from(address!("ffffffffffffffffffffffffffffffffffffffff"))
        .to(to_address)
        .gas_limit(gas_limit)
        .max_priority_fee_per_gas(gas_price_ceil)
        .max_fee_per_gas(gas_price_ceil)
        .value(U256::ZERO)
        .input(data.into())
        .nonce(nonce);
    if let Some(auth) = au {
        tx = tx.with_authorization_list(vec![auth.clone().into_max_fill().into()])
    }

    // these conversions should not fail.
    let ty = tx.build_typed_tx().unwrap();

    match ty {
        TypedTransaction::Eip1559(mut tx) => {
            tx.set_chain_id(chain_id);
            let tx_envelope: TxEnvelope = tx
                .into_signed(Signature::new(U256::MAX, U256::MAX, false))
                .into();
            let mut encoded = vec![];
            tx_envelope.encode(&mut encoded);

            encoded.into()
        }
        TypedTransaction::Eip7702(mut tx) => {
            tx.set_chain_id(chain_id);
            let tx_envelope: TxEnvelope = tx
                .into_signed(Signature::new(U256::MAX, U256::MAX, false))
                .into();
            let mut encoded = vec![];
            tx_envelope.encode(&mut encoded);

            encoded.into()
        }
        _ => {
            panic!("transaction is neither EIP-1559 nor EIP-7702");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{thread, time::Duration};

    use alloy_eips::eip7702::Authorization;
    use alloy_primitives::{Address, B256, Bytes, U256};
    use alloy_provider::RootProvider;
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use alloy_sol_types::{SolCall, SolError};
    use rundler_contracts::{
        v0_6::{
            IEntryPoint::{
                handleAggregatedOpsCall as HandleAggregatedOpsCallV0_6,
                handleOpsCall as HandleOpsCallV0_6,
            },
            UserOperation as ContractUserOperation,
            UserOpsPerAggregator as UserOpsPerAggregatorV0_6,
        },
        v0_7::{
            IEntryPoint::{
                FailedOp, getUserOpHashCall,
                handleAggregatedOpsCall as HandleAggregatedOpsCallV0_7,
                handleOpsCall as HandleOpsCallV0_7,
            },
            PackedUserOperation, UserOpsPerAggregator as UserOpsPerAggregatorV0_7,
        },
    };
    use rundler_types::{
        EntryPointVersion, GasFees, UserOperation as _, UserOpsPerAggregator,
        authorization::Eip7702Auth, chain::ChainSpec, da::DAGasOracleType, v0_6, v0_7,
    };
    use serde_json::{Value, json};
    use tiny_http::{Response, Server};

    use super::{
        abi_args_are_compact, aggregated_op_count_fits, count_aggregated_ops,
        handle_ops_calldata_is_compact, is_base_fee_too_low,
    };
    use crate::{
        AlloyEntryPointV0_6, AlloyEntryPointV0_7, AlloyEvmProvider, AnyNetwork, BundleHandler,
        EvmProvider, GethDebugTracingCallOptions, HandleOpsOut, SimulationProvider,
        SimulationTransactionRequest, StateOverride, ZeroDAGasOracle,
        decode_v0_6_ops_from_calldata, decode_v0_7_ops_from_calldata,
    };

    const VERIFICATION_GAS: u64 = 5_000_000;

    #[tokio::test]
    async fn handle_ops_check_runs_on_latest_block() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr()).parse().unwrap();
        let worker = thread::spawn(move || {
            let mut params = vec![];
            for _ in 0..2 {
                let mut request = server
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap()
                    .unwrap();
                let body: Value = serde_json::from_reader(request.as_reader()).unwrap();
                let response = json!({"jsonrpc": "2.0", "id": body["id"], "result": "0x"});
                request
                    .respond(Response::from_string(response.to_string()))
                    .unwrap();
                params.push((body["method"].clone(), body["params"].clone()));
            }
            params
        });
        let chain_spec = ChainSpec::default();
        let provider = RootProvider::<AnyNetwork>::new_http(url);

        let ep_v06 = AlloyEntryPointV0_6::new(
            chain_spec.clone(),
            VERIFICATION_GAS,
            10_000_000,
            10_000_000,
            5_000_000,
            provider.clone(),
            ZeroDAGasOracle,
        );
        let op_v06 = v0_6::UserOperationBuilder::from_contract(
            &chain_spec,
            ContractUserOperation::default(),
        )
        .unwrap()
        .build();
        call_handle_ops_with_one_op(&ep_v06, op_v06).await;

        let ep_v07 = AlloyEntryPointV0_7::new(
            chain_spec.clone(),
            EntryPointVersion::V0_7,
            VERIFICATION_GAS,
            10_000_000,
            10_000_000,
            5_000_000,
            provider,
            ZeroDAGasOracle,
        );
        let op_v07 = v0_7::UserOperationBuilder::from_packed(
            PackedUserOperation::default(),
            &chain_spec,
            EntryPointVersion::V0_7,
            None,
        )
        .unwrap()
        .build();
        call_handle_ops_with_one_op(&ep_v07, op_v07).await;

        // `pending` would include the builder's own unmined transactions.
        for (method, params) in worker.join().unwrap() {
            assert_eq!(method, "eth_call");
            assert_eq!(params[1], "latest");
        }
    }

    async fn call_handle_ops_with_one_op<B: BundleHandler>(ep: &B, op: B::UO) {
        let ops = vec![UserOpsPerAggregator {
            user_ops: vec![op],
            aggregator: Address::ZERO,
            signature: Bytes::new(),
        }];
        let out = ep
            .call_handle_ops(
                ops,
                Address::ZERO,
                1_000_000,
                GasFees::default(),
                None,
                false,
            )
            .await
            .unwrap();
        assert!(matches!(out, HandleOpsOut::Success));
    }

    #[tokio::test]
    async fn validation_rpc_preserves_nitro_option_and_revert_decoding() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr()).parse().unwrap();
        let worker = thread::spawn(move || {
            for method in ["eth_call", "eth_call", "debug_traceCall"] {
                let mut request = server
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap()
                    .unwrap();
                let body: Value = serde_json::from_reader(request.as_reader()).unwrap();
                assert_eq!(body["method"], method);
                assert_eq!(body["params"][0]["skipL1Charging"], true);
                assert_eq!(body["params"][0]["gas"], "0x4c4b40");
                assert_eq!(body["params"][1], "0x7b");
                let response = if method == "eth_call" {
                    let revert = FailedOp {
                        opIndex: U256::ZERO,
                        reason: "AA25 invalid account nonce".to_string(),
                    };
                    // FailedOp has the same ABI for both entry point versions.
                    let data = revert.abi_encode();
                    json!({"jsonrpc": "2.0", "id": body["id"], "error": {
                        "code": 3, "message": "execution reverted", "data": Bytes::from(data)
                    }})
                } else {
                    json!({"jsonrpc": "2.0", "id": body["id"], "result": {
                        "gas": 0, "failed": false, "returnValue": "", "structLogs": []
                    }})
                };
                request
                    .respond(Response::from_string(response.to_string()))
                    .unwrap();
            }
        });
        let chain_spec = ChainSpec {
            da_gas_oracle_type: DAGasOracleType::CachedNitro,
            da_pre_verification_gas: true,
            include_da_gas_in_gas_limit: true,
            ..ChainSpec::default()
        };
        let provider = RootProvider::<AnyNetwork>::new_http(url);
        let ep_v06 = AlloyEntryPointV0_6::new(
            chain_spec.clone(),
            VERIFICATION_GAS,
            10_000_000,
            10_000_000,
            5_000_000,
            provider.clone(),
            ZeroDAGasOracle,
        );
        let op_v06 = v0_6::UserOperationBuilder::from_contract(
            &chain_spec,
            ContractUserOperation::default(),
        )
        .unwrap()
        .build();
        let result = ep_v06
            .simulate_validation(op_v06, Some(123.into()))
            .await
            .unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("AA25 invalid account nonce")
        );

        let ep_v07 = AlloyEntryPointV0_7::new(
            chain_spec.clone(),
            EntryPointVersion::V0_7,
            VERIFICATION_GAS,
            10_000_000,
            10_000_000,
            5_000_000,
            provider.clone(),
            ZeroDAGasOracle,
        );
        let op_v07 = v0_7::UserOperationBuilder::from_packed(
            PackedUserOperation::default(),
            &chain_spec,
            EntryPointVersion::V0_7,
            None,
        )
        .unwrap()
        .build();
        let result = ep_v07
            .simulate_validation(op_v07.clone(), Some(123.into()))
            .await
            .unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("AA25 invalid account nonce")
        );
        let (tx, overrides) = ep_v07.get_tracer_simulate_validation_call(op_v07).unwrap();
        let trace_options = GethDebugTracingCallOptions {
            state_overrides: Some(overrides),
            ..GethDebugTracingCallOptions::default()
        };
        AlloyEvmProvider::new(provider)
            .debug_trace_call(tx, Some(123.into()), trace_options)
            .await
            .unwrap();
        worker.join().unwrap();
    }

    fn validation_requests(
        oracle_type: DAGasOracleType,
        pvg: u128,
    ) -> Vec<(SimulationTransactionRequest, StateOverride)> {
        let chain_spec = ChainSpec {
            da_gas_oracle_type: oracle_type,
            da_pre_verification_gas: true,
            include_da_gas_in_gas_limit: true,
            ..ChainSpec::default()
        };
        let provider =
            RootProvider::<AnyNetwork>::new_http("http://localhost:8545".parse().unwrap());
        let ep = AlloyEntryPointV0_6::new(
            chain_spec.clone(),
            VERIFICATION_GAS,
            10_000_000,
            10_000_000,
            5_000_000,
            provider.clone(),
            ZeroDAGasOracle,
        );
        let op = v0_6::UserOperationBuilder::new(
            &chain_spec,
            v0_6::UserOperationRequiredFields {
                sender: Address::ZERO,
                nonce: U256::ZERO,
                init_code: Bytes::new(),
                call_data: Bytes::from_static(&[1, 2, 3]),
                signature: Bytes::new(),
                paymaster_and_data: Bytes::new(),
                call_gas_limit: 100_000,
                verification_gas_limit: 100_000,
                pre_verification_gas: pvg,
                max_fee_per_gas: 0,
                max_priority_fee_per_gas: 0,
            },
        )
        .build();
        let mut calls = vec![ep.get_tracer_simulate_validation_call(op).unwrap()];
        for version in [
            EntryPointVersion::V0_7,
            EntryPointVersion::V0_8,
            EntryPointVersion::V0_9,
        ] {
            let ep = AlloyEntryPointV0_7::new(
                chain_spec.clone(),
                version,
                VERIFICATION_GAS,
                10_000_000,
                10_000_000,
                5_000_000,
                provider.clone(),
                ZeroDAGasOracle,
            );
            let op = v0_7::UserOperationBuilder::new(
                &chain_spec,
                version,
                v0_7::UserOperationRequiredFields {
                    sender: Address::ZERO,
                    nonce: U256::ZERO,
                    call_data: Bytes::from_static(&[1, 2, 3]),
                    signature: Bytes::new(),
                    call_gas_limit: 100_000,
                    verification_gas_limit: 100_000,
                    pre_verification_gas: pvg,
                    max_fee_per_gas: 0,
                    max_priority_fee_per_gas: 0,
                },
            )
            .build();
            calls.push(ep.get_tracer_simulate_validation_call(op).unwrap());
        }
        calls
    }

    #[test]
    fn nitro_validation_preserves_execution_budget_with_zero_or_large_pvg() {
        for pvg in [0, 10_000_000] {
            let ordinary = validation_requests(DAGasOracleType::None, pvg);
            for oracle_type in [DAGasOracleType::ArbitrumNitro, DAGasOracleType::CachedNitro] {
                for ((tx, overrides), (ordinary_tx, ordinary_overrides)) in
                    validation_requests(oracle_type, pvg)
                        .into_iter()
                        .zip(&ordinary)
                {
                    let json = serde_json::to_value(&tx).unwrap();
                    assert_eq!(json["skipL1Charging"], true);
                    assert_eq!(tx.gas, Some(VERIFICATION_GAS));
                    assert_eq!(tx.input, ordinary_tx.input);
                    assert_eq!(tx.to, ordinary_tx.to);
                    assert_eq!(tx.from, ordinary_tx.from);
                    assert_eq!(&overrides, ordinary_overrides);
                }
            }
        }
    }

    #[test]
    fn non_nitro_validation_keeps_existing_gas_allowance() {
        for oracle_type in [
            DAGasOracleType::None,
            DAGasOracleType::OptimismBedrock,
            DAGasOracleType::LocalBedrock,
        ] {
            for pvg in [0, 10_000_000] {
                for (tx, _) in validation_requests(oracle_type, pvg) {
                    let json = serde_json::to_value(&tx).unwrap();
                    assert!(json.get("skipL1Charging").is_none());
                    if pvg == 0 {
                        assert_eq!(tx.gas, Some(VERIFICATION_GAS));
                    } else {
                        assert!(tx.gas.unwrap() > VERIFICATION_GAS);
                    }
                }
            }
        }
    }

    #[test]
    fn classifies_base_fee_too_low() {
        // Geth/Reth, as returned by HyperEVM for a bundle validation call.
        assert!(is_base_fee_too_low(
            "max fee per gas less than block base fee"
        ));
        assert!(is_base_fee_too_low(
            "err: max fee per gas less than block base fee: address 0x1, maxFeePerGas: 1 baseFee: 2"
        ));
        assert!(is_base_fee_too_low("Fee cap less than block base fee"));
    }

    #[test]
    fn ignores_unrelated_errors() {
        assert!(!is_base_fee_too_low("execution reverted"));
        assert!(!is_base_fee_too_low("nonce too low"));
        assert!(!is_base_fee_too_low("insufficient funds for gas * price"));
        // A submission-time underpriced error is a different condition.
        assert!(!is_base_fee_too_low("transaction underpriced"));
    }

    /// Which fields of the v0.6 `UserOperation` struct are `bytes`, in order.
    const USER_OP_V0_6_BYTES_FIELDS: [bool; 11] = [
        false, false, true, true, false, false, false, false, false, true, true,
    ];

    /// Which fields of the v0.7 `PackedUserOperation` struct are `bytes`, in order.
    const PACKED_USER_OP_BYTES_FIELDS: [bool; 9] =
        [false, false, true, true, false, false, false, true, true];

    /// `handleOps(ops, beneficiary)` calldata whose `num_ops` ops all point at one
    /// struct, and whose `bytes` fields all point at one `tail_len`-byte region.
    fn aliased_handle_ops_calldata(
        selector: [u8; 4],
        bytes_fields: &[bool],
        num_ops: usize,
        tail_len: usize,
    ) -> Bytes {
        let word = |value: usize| U256::from(value).to_be_bytes::<32>();
        let mut calldata = selector.to_vec();
        // Arguments: the offset of `ops`, then `beneficiary`.
        calldata.extend(word(64));
        calldata.extend(word(0));
        // `ops`: its length, then one offset per op, counted from the first offset. All
        // of them point at the struct right after the offsets.
        calldata.extend(word(num_ops));
        for _ in 0..num_ops {
            calldata.extend(word(num_ops * 32));
        }
        // The struct: each `bytes` field points at the region right after the struct.
        let tail_offset = bytes_fields.len() * 32;
        for &is_bytes in bytes_fields {
            calldata.extend(word(if is_bytes { tail_offset } else { 0 }));
        }
        calldata.extend(word(tail_len));
        calldata.resize(calldata.len() + tail_len.div_ceil(32) * 32, 0);
        Bytes::from(calldata)
    }

    #[test]
    fn decode_ops_from_calldata_v0_6_skips_aliased_offsets() {
        let chain_spec = ChainSpec::default();
        let calldata = aliased_handle_ops_calldata(
            HandleOpsCallV0_6::SELECTOR,
            &USER_OP_V0_6_BYTES_FIELDS,
            64,
            1024,
        );

        // A plain decode accepts the aliased offsets and copies the shared region for
        // every `bytes` field of every op.
        let call = HandleOpsCallV0_6::abi_decode(&calldata).unwrap();
        assert_eq!(call.ops.len(), 64);
        assert!(call.abi_encoded_size() > 50 * calldata.len());

        let ops = decode_v0_6_ops_from_calldata(
            &chain_spec,
            chain_spec.entry_point_address_v0_6,
            &calldata,
        );
        assert!(ops.is_empty());
    }

    #[test]
    fn decode_ops_from_calldata_v0_7_skips_aliased_offsets() {
        let chain_spec = ChainSpec::default();
        let calldata = aliased_handle_ops_calldata(
            HandleOpsCallV0_7::SELECTOR,
            &PACKED_USER_OP_BYTES_FIELDS,
            64,
            1024,
        );

        // A plain decode accepts the aliased offsets and copies the shared region for
        // every `bytes` field of every op.
        let call = HandleOpsCallV0_7::abi_decode(&calldata).unwrap();
        assert_eq!(call.ops.len(), 64);
        assert!(call.abi_encoded_size() > 50 * calldata.len());

        let ops = decode_v0_7_ops_from_calldata(
            &chain_spec,
            chain_spec.entry_point_address_v0_7,
            &calldata,
            &[],
        );
        assert!(ops.is_empty());
    }

    /// `handleAggregatedOps(opsPerAggregator, beneficiary)` calldata whose `num_groups`
    /// groups all point at one group with a zero aggregator. That group's `num_ops` ops all
    /// point at one struct with empty `bytes` fields, and its signature is
    /// `signature_len` bytes.
    fn aliased_handle_aggregated_ops_calldata(
        selector: [u8; 4],
        bytes_fields: &[bool],
        num_groups: usize,
        num_ops: usize,
        signature_len: usize,
    ) -> Bytes {
        let word = |value: usize| U256::from(value).to_be_bytes::<32>();
        let struct_len = bytes_fields.len() * 32;
        let mut calldata = selector.to_vec();
        // Arguments: the offset of `opsPerAggregator`, then `beneficiary`.
        calldata.extend(word(64));
        calldata.extend(word(0));
        // `opsPerAggregator`: its length, then one offset per group, counted from the
        // first offset. All of them point at the group right after the offsets.
        calldata.extend(word(num_groups));
        for _ in 0..num_groups {
            calldata.extend(word(num_groups * 32));
        }
        // The group: the offset of `userOps`, a zero `aggregator`, and the offset of
        // `signature`, counted from the start of the group. `userOps` comes right after
        // these three words, followed by the struct, an empty `bytes` region and the
        // signature.
        let signature_offset = 3 * 32 + (1 + num_ops) * 32 + struct_len + 32;
        calldata.extend(word(3 * 32));
        calldata.extend(word(0));
        calldata.extend(word(signature_offset));
        // `userOps`: its length, then one offset per op, all pointing at the struct right
        // after the offsets.
        calldata.extend(word(num_ops));
        for _ in 0..num_ops {
            calldata.extend(word(num_ops * 32));
        }
        // The struct: each `bytes` field points at the empty region right after it.
        for &is_bytes in bytes_fields {
            calldata.extend(word(if is_bytes { struct_len } else { 0 }));
        }
        calldata.extend(word(0));
        calldata.extend(word(signature_len));
        calldata.resize(calldata.len() + signature_len.div_ceil(32) * 32, 0);
        Bytes::from(calldata)
    }

    #[test]
    fn decode_ops_from_calldata_v0_6_skips_aliased_groups() {
        let chain_spec = ChainSpec::default();
        // Groups that all point at one group, whose ops all point at one struct. The op
        // count is the product of the two counts, while the calldata grows with their sum.
        let nested = aliased_handle_aggregated_ops_calldata(
            HandleAggregatedOpsCallV0_6::SELECTOR,
            &USER_OP_V0_6_BYTES_FIELDS,
            64,
            64,
            0,
        );
        let call = HandleAggregatedOpsCallV0_6::abi_decode(&nested).unwrap();
        let num_ops: usize = call
            .opsPerAggregator
            .iter()
            .map(|group| group.userOps.len())
            .sum();
        assert_eq!(num_ops, 64 * 64);
        assert!(!aggregated_op_count_fits::<HandleAggregatedOpsCallV0_6>(
            &nested[4..]
        ));

        // Groups with no ops and a zero aggregator, whose signatures all point at one
        // region.
        let signatures = aliased_handle_aggregated_ops_calldata(
            HandleAggregatedOpsCallV0_6::SELECTOR,
            &USER_OP_V0_6_BYTES_FIELDS,
            64,
            0,
            1024,
        );
        let call = HandleAggregatedOpsCallV0_6::abi_decode(&signatures).unwrap();
        assert!(call.abi_encoded_size() > 10 * signatures.len());

        for calldata in [nested, signatures] {
            let ops = decode_v0_6_ops_from_calldata(
                &chain_spec,
                chain_spec.entry_point_address_v0_6,
                &calldata,
            );
            assert!(ops.is_empty());
        }
    }

    #[test]
    fn decode_ops_from_calldata_v0_7_skips_aliased_groups() {
        let chain_spec = ChainSpec::default();
        // Groups that all point at one group, whose ops all point at one struct. The op
        // count is the product of the two counts, while the calldata grows with their sum.
        let nested = aliased_handle_aggregated_ops_calldata(
            HandleAggregatedOpsCallV0_7::SELECTOR,
            &PACKED_USER_OP_BYTES_FIELDS,
            64,
            64,
            0,
        );
        let call = HandleAggregatedOpsCallV0_7::abi_decode(&nested).unwrap();
        let num_ops: usize = call
            .opsPerAggregator
            .iter()
            .map(|group| group.userOps.len())
            .sum();
        assert_eq!(num_ops, 64 * 64);
        assert!(!aggregated_op_count_fits::<HandleAggregatedOpsCallV0_7>(
            &nested[4..]
        ));

        // Groups with no ops and a zero aggregator, whose signatures all point at one
        // region.
        let signatures = aliased_handle_aggregated_ops_calldata(
            HandleAggregatedOpsCallV0_7::SELECTOR,
            &PACKED_USER_OP_BYTES_FIELDS,
            64,
            0,
            1024,
        );
        let call = HandleAggregatedOpsCallV0_7::abi_decode(&signatures).unwrap();
        assert!(call.abi_encoded_size() > 10 * signatures.len());

        for calldata in [nested, signatures] {
            let ops = decode_v0_7_ops_from_calldata(
                &chain_spec,
                chain_spec.entry_point_address_v0_7,
                &calldata,
                &[],
            );
            assert!(ops.is_empty());
        }
    }

    #[test]
    fn count_aggregated_ops_follows_offsets() {
        let group_sizes = [2, 0, 3];
        let v0_6 = HandleAggregatedOpsCallV0_6 {
            opsPerAggregator: group_sizes
                .into_iter()
                .map(|size| UserOpsPerAggregatorV0_6 {
                    userOps: vec![ContractUserOperation::default(); size],
                    aggregator: Address::repeat_byte(3),
                    signature: Bytes::from_static(&[4; 96]),
                })
                .collect(),
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        let v0_7 = HandleAggregatedOpsCallV0_7 {
            opsPerAggregator: group_sizes
                .into_iter()
                .map(|size| UserOpsPerAggregatorV0_7 {
                    userOps: vec![PackedUserOperation::default(); size],
                    aggregator: Address::repeat_byte(3),
                    signature: Bytes::from_static(&[4; 96]),
                })
                .collect(),
            beneficiary: Address::ZERO,
        }
        .abi_encode();

        for calldata in [v0_6, v0_7] {
            let args = &calldata[4..];
            assert_eq!(count_aggregated_ops(args, usize::MAX), Some(5));
            // Counting stops once it passes the limit.
            assert_eq!(count_aggregated_ops(args, 1), Some(2));
            // The array length sits past the end of truncated arguments.
            assert_eq!(count_aggregated_ops(&args[..64], usize::MAX), None);
        }
    }

    #[test]
    fn decode_ops_from_calldata_v0_6_keeps_canonical_bundles() {
        let chain_spec = ChainSpec::default();
        let ops = vec![
            ContractUserOperation {
                sender: Address::repeat_byte(1),
                callData: Bytes::from_static(&[1; 100]),
                signature: Bytes::from_static(&[2; 65]),
                ..Default::default()
            },
            ContractUserOperation {
                sender: Address::repeat_byte(2),
                ..Default::default()
            },
        ];
        let handle_ops = HandleOpsCallV0_6 {
            ops: ops.clone(),
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        let handle_aggregated_ops = HandleAggregatedOpsCallV0_6 {
            opsPerAggregator: vec![UserOpsPerAggregatorV0_6 {
                userOps: ops,
                aggregator: Address::repeat_byte(3),
                signature: Bytes::from_static(&[4; 96]),
            }],
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        // Data appended after the arguments (e.g. an attribution suffix) is ignored.
        let with_suffix = [handle_ops.clone(), vec![0xab; 20]].concat();

        for calldata in [handle_ops, handle_aggregated_ops, with_suffix] {
            let decoded = decode_v0_6_ops_from_calldata(
                &chain_spec,
                chain_spec.entry_point_address_v0_6,
                &Bytes::from(calldata),
            );
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].user_ops.len(), 2);
        }
    }

    #[test]
    fn decode_ops_from_calldata_v0_7_keeps_canonical_bundles() {
        let chain_spec = ChainSpec::default();
        let ops = vec![
            PackedUserOperation {
                sender: Address::repeat_byte(1),
                callData: Bytes::from_static(&[1; 100]),
                signature: Bytes::from_static(&[2; 65]),
                ..Default::default()
            },
            PackedUserOperation {
                sender: Address::repeat_byte(2),
                ..Default::default()
            },
        ];
        let handle_ops = HandleOpsCallV0_7 {
            ops: ops.clone(),
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        let handle_aggregated_ops = HandleAggregatedOpsCallV0_7 {
            opsPerAggregator: vec![UserOpsPerAggregatorV0_7 {
                userOps: ops,
                aggregator: Address::repeat_byte(3),
                signature: Bytes::from_static(&[4; 96]),
            }],
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        // Data appended after the arguments (e.g. an attribution suffix) is ignored.
        let with_suffix = [handle_ops.clone(), vec![0xab; 20]].concat();

        for calldata in [handle_ops, handle_aggregated_ops, with_suffix] {
            let decoded = decode_v0_7_ops_from_calldata(
                &chain_spec,
                chain_spec.entry_point_address_v0_7,
                &Bytes::from(calldata),
                &[],
            );
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].user_ops.len(), 2);
        }
    }

    #[test]
    fn handle_ops_calldata_is_compact_rejects_other_calls() {
        let is_compact =
            handle_ops_calldata_is_compact::<HandleOpsCallV0_7, HandleAggregatedOpsCallV0_7>;
        let handle_ops = HandleOpsCallV0_7 {
            ops: vec![PackedUserOperation::default()],
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        assert!(is_compact(&handle_ops));

        // Calls to other entry point functions are never decoded, and neither is calldata
        // too short to hold a selector.
        let get_user_op_hash = getUserOpHashCall {
            userOp: PackedUserOperation::default(),
        }
        .abi_encode();
        assert!(!is_compact(&get_user_op_hash));
        assert!(!is_compact(&handle_ops[..3]));
    }

    /// `handleOps(ops, beneficiary)` calldata with one op whose `bytes` fields each hold
    /// one byte, with no padding after them. Its other fields are zero.
    fn unpadded_handle_ops_calldata(selector: [u8; 4], bytes_fields: &[bool]) -> Bytes {
        let word = |value: usize| U256::from(value).to_be_bytes::<32>();
        let mut calldata = selector.to_vec();
        // Arguments: the offset of `ops`, then `beneficiary`.
        calldata.extend(word(64));
        calldata.extend(word(0));
        // `ops`: one op, right after its offset.
        calldata.extend(word(1));
        calldata.extend(word(32));
        // The struct, then each `bytes` value as its length and its one byte.
        let mut tail = vec![];
        for &is_bytes in bytes_fields {
            if is_bytes {
                calldata.extend(word(bytes_fields.len() * 32 + tail.len()));
                tail.extend(word(1));
                tail.push(1);
            } else {
                calldata.extend(word(0));
            }
        }
        calldata.extend(tail);
        Bytes::from(calldata)
    }

    #[test]
    fn abi_args_are_compact_allows_missing_padding() {
        // One-byte values carry the most padding for their size.
        let v0_6 =
            unpadded_handle_ops_calldata(HandleOpsCallV0_6::SELECTOR, &USER_OP_V0_6_BYTES_FIELDS);
        let call = HandleOpsCallV0_6::abi_decode(&v0_6).unwrap();
        assert_eq!(call.ops[0].signature, Bytes::from_static(&[1]));
        assert!(call.abi_encoded_size() > v0_6.len());
        assert!(abi_args_are_compact::<HandleOpsCallV0_6>(&v0_6[4..]));

        let v0_7 =
            unpadded_handle_ops_calldata(HandleOpsCallV0_7::SELECTOR, &PACKED_USER_OP_BYTES_FIELDS);
        let call = HandleOpsCallV0_7::abi_decode(&v0_7).unwrap();
        assert_eq!(call.ops[0].signature, Bytes::from_static(&[1]));
        assert!(call.abi_encoded_size() > v0_7.len());
        assert!(abi_args_are_compact::<HandleOpsCallV0_7>(&v0_7[4..]));
    }

    #[test]
    fn abi_args_are_compact_allows_at_most_one_and_a_half_times_the_args() {
        // One op whose four `bytes` fields share one region, so the canonical encoding
        // holds the region four times: 672 bytes from 480 (1.4 times) for a one-word
        // region, and 800 bytes from 512 (1.5625 times) for a two-word region.
        for (region_len, args_len, canonical_len, compact) in
            [(32, 480, 672, true), (64, 512, 800, false)]
        {
            let calldata = aliased_handle_ops_calldata(
                HandleOpsCallV0_7::SELECTOR,
                &PACKED_USER_OP_BYTES_FIELDS,
                1,
                region_len,
            );
            let call = HandleOpsCallV0_7::abi_decode(&calldata).unwrap();
            assert_eq!(calldata.len() - 4, args_len);
            assert_eq!(call.abi_encoded_size(), canonical_len);
            assert_eq!(
                abi_args_are_compact::<HandleOpsCallV0_7>(&calldata[4..]),
                compact,
                "{canonical_len} canonical bytes from {args_len}"
            );
        }
    }

    #[test]
    fn decode_ops_from_calldata_keeps_bundles_without_trailing_padding() {
        // An encoder can leave out the padding after the last value, here the signature.
        let chain_spec = ChainSpec::default();
        let signature = Bytes::from_static(&[2; 65]);
        let trim = |calldata: Vec<u8>| Bytes::copy_from_slice(&calldata[..calldata.len() - 31]);

        let v0_6 = trim(
            HandleOpsCallV0_6 {
                ops: vec![ContractUserOperation {
                    sender: Address::repeat_byte(1),
                    signature: signature.clone(),
                    ..Default::default()
                }],
                beneficiary: Address::ZERO,
            }
            .abi_encode(),
        );
        let decoded =
            decode_v0_6_ops_from_calldata(&chain_spec, chain_spec.entry_point_address_v0_6, &v0_6);
        assert_eq!(decoded[0].user_ops[0].signature(), &signature);

        let v0_7 = trim(
            HandleOpsCallV0_7 {
                ops: vec![PackedUserOperation {
                    sender: Address::repeat_byte(1),
                    signature: signature.clone(),
                    ..Default::default()
                }],
                beneficiary: Address::ZERO,
            }
            .abi_encode(),
        );
        let decoded = decode_v0_7_ops_from_calldata(
            &chain_spec,
            chain_spec.entry_point_address_v0_7,
            &v0_7,
            &[],
        );
        assert_eq!(decoded[0].user_ops[0].signature(), &signature);
    }

    #[test]
    fn decode_ops_from_calldata_v0_7_reads_short_init_codes() {
        // Entry point v0.8 reads a 2-byte init code of 0x7702 as the EIP-7702 marker. An
        // init code too short for a factory address can't be decoded, so that op is skipped
        // and the rest of the bundle still decodes.
        let chain_spec = ChainSpec::default();
        let ops = vec![
            PackedUserOperation {
                sender: Address::repeat_byte(1),
                ..Default::default()
            },
            PackedUserOperation {
                sender: Address::repeat_byte(2),
                initCode: Bytes::from_static(&[0x77, 0x02]),
                ..Default::default()
            },
            PackedUserOperation {
                sender: Address::repeat_byte(3),
                initCode: Bytes::from_static(&[0x11]),
                ..Default::default()
            },
        ];
        let calldata = HandleOpsCallV0_7 {
            ops,
            beneficiary: Address::ZERO,
        }
        .abi_encode();

        let decoded = decode_v0_7_ops_from_calldata(
            &chain_spec,
            chain_spec.entry_point_address_v0_8,
            &Bytes::from(calldata),
            &[],
        );
        let user_ops = &decoded[0].user_ops;
        assert_eq!(user_ops.len(), 2);
        assert_eq!(user_ops[0].factory(), None);
        assert_eq!(user_ops[1].factory(), Some(v0_7::EIP7702_FACTORY_MARKER));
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
    fn decode_ops_from_calldata_v0_7_gives_ops_their_senders_authorizations() {
        let chain_spec = ChainSpec::default();
        let (other, _) = signed_auth(2, Address::repeat_byte(0x22));
        let (first, sender) = signed_auth(1, Address::repeat_byte(0x11));
        let (second, _) = signed_auth(1, Address::repeat_byte(0x33));
        let auth_list = [other, first.clone(), second];
        let ops = vec![
            PackedUserOperation {
                sender,
                ..Default::default()
            },
            PackedUserOperation {
                sender: Address::repeat_byte(9),
                ..Default::default()
            },
        ];
        let handle_ops = HandleOpsCallV0_7 {
            ops: ops.clone(),
            beneficiary: Address::ZERO,
        }
        .abi_encode();
        let handle_aggregated_ops = HandleAggregatedOpsCallV0_7 {
            opsPerAggregator: vec![UserOpsPerAggregatorV0_7 {
                userOps: ops,
                aggregator: Address::repeat_byte(3),
                signature: Bytes::new(),
            }],
            beneficiary: Address::ZERO,
        }
        .abi_encode();

        for calldata in [handle_ops, handle_aggregated_ops] {
            let decoded = decode_v0_7_ops_from_calldata(
                &chain_spec,
                chain_spec.entry_point_address_v0_7,
                &Bytes::from(calldata),
                &auth_list,
            );
            let user_ops = &decoded[0].user_ops;
            assert_eq!(user_ops[0].authorization_tuple(), Some(&first));
            assert_eq!(user_ops[1].authorization_tuple(), None);
        }
    }
}

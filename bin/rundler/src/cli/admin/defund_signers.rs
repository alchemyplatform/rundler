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

use std::time::Duration;

use alloy_consensus::{SignableTransaction, TxEnvelope, TypedTransaction};
use alloy_eips::eip2718::Encodable2718;
use alloy_network::{ReceiptResponse, TransactionBuilder};
use alloy_primitives::{Address, Signature, TxHash, U256};
use anyhow::{Context, bail};
use clap::Args;
use rundler_provider::{
    DAGasOracle, EvmProvider, Providers, TransactionReceipt, TransactionRequest,
};
use rundler_signer::{SignerLease, mapping::FundingGroup, utils};
use rundler_task::TaskSpawnerExt;
use rundler_types::{EntryPointVersion, chain::ChainSpec};

use crate::cli::signer::SignerArgs;

#[derive(Debug, Args)]
pub(super) struct DefundSignersArgs {
    /// The number of signers to defund
    #[arg(short, long)]
    pub(super) count: Option<usize>,

    /// Signer arguments
    #[command(flatten)]
    pub(super) signer_args: SignerArgs,

    /// Broadcast the defunding transactions
    #[arg(short, long)]
    pub(super) broadcast: bool,

    /// The address to send the defunding transactions to. Required with the legacy layout;
    /// with the mapping layout each key defaults to its own group's funding key
    #[arg(short, long, value_parser = parse_address)]
    pub(super) to: Option<Address>,

    /// Mapping layout only: defund these keys, by address or KMS key id
    #[arg(long = "keys", value_delimiter = ',')]
    pub(super) keys: Vec<String>,

    /// Mapping layout only: defund only keys of these entry points, e.g. `v0.6,v0.7`
    #[arg(long = "entry-point", value_delimiter = ',')]
    pub(super) entry_points: Vec<EntryPointVersion>,

    /// Mapping layout only: defund only keys of these funding groups, e.g. `a,b`
    #[arg(long = "group", value_delimiter = ',')]
    pub(super) groups: Vec<FundingGroup>,

    /// Mapping layout only: defund only keys no pod registers, at a position at or above
    /// `SIGNER_COUNTS` for their entry point
    #[arg(long = "unused")]
    pub(super) unused: bool,

    /// Mapping layout only: send the whole balance minus the transaction fee instead of keeping
    /// `fund_to`. Only for keys no pod registers
    #[arg(long = "drain")]
    pub(super) drain: bool,
}

impl DefundSignersArgs {
    /// The flags that only apply to `--signer.layout mapping`.
    pub(super) fn mapping_only_flags(&self) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if !self.keys.is_empty() {
            flags.push("--keys");
        }
        if !self.entry_points.is_empty() {
            flags.push("--entry-point");
        }
        if !self.groups.is_empty() {
            flags.push("--group");
        }
        if self.unused {
            flags.push("--unused");
        }
        if self.drain {
            flags.push("--drain");
        }
        flags
    }
}

fn parse_address(s: &str) -> Result<Address, String> {
    s.parse()
        .map_err(|e| format!("Invalid address: {s} error: {e:?}"))
}

pub(super) async fn defund_signers(
    mut args: DefundSignersArgs,
    chain_spec: ChainSpec,
    providers: impl Providers + 'static,
    task_spawner: impl TaskSpawnerExt + 'static,
) -> anyhow::Result<()> {
    let mapping_only = args.mapping_only_flags();
    if !mapping_only.is_empty() {
        bail!(
            "{}: only supported with --signer.layout mapping",
            mapping_only.join(", ")
        );
    }
    let Some(to) = args.to else {
        bail!("--to is required with the legacy signer layout");
    };
    let Some(fund_to) = args.signer_args.fund_to else {
        anyhow::bail!("Fund to balance not set");
    };
    if args.signer_args.fund_below.is_none() {
        // If fund below is not set, set it to the fund to balance
        // This is not used in this command, but is required by the signer manager
        args.signer_args.fund_below = Some(fund_to);
    }

    let signing_scheme = args.signer_args.signing_scheme(args.count)?;

    let signer_manager = rundler_signer::new_signer_manager(
        &signing_scheme,
        false,
        &chain_spec,
        providers.evm().clone(),
        providers.da_gas_oracle().clone(),
        &task_spawner,
    )
    .await?;

    let balances = providers
        .evm()
        .get_balances(signer_manager.addresses())
        .await?;

    let mut total = U256::ZERO;
    let mut signers_to_defund = vec![];
    for (address, balance) in &balances {
        if *balance > fund_to {
            let to_defund = balance - fund_to;
            let balance = alloy_primitives::utils::format_ether(*balance);
            let to_defund_str = alloy_primitives::utils::format_ether(to_defund);
            println!("Signer: {address:?} Balance: {balance} To defund: {to_defund_str}");
            total += to_defund;
            signers_to_defund.push((address, to_defund));
        }
    }

    println!(
        "Total to defund: {} to address {:?}",
        alloy_primitives::utils::format_ether(total),
        to
    );

    if !args.broadcast {
        return Ok(());
    }

    let mut tasks = vec![];
    for (address, amount) in signers_to_defund {
        let signer = signer_manager.lease_signer_by_address(address).unwrap();
        tasks.push(defund_signer(
            signer,
            chain_spec.clone(),
            to,
            amount,
            providers.evm().clone(),
            providers.da_gas_oracle().clone(),
            &args.signer_args,
        ));
    }

    let results = futures::future::join_all(tasks).await;
    let sent = results.len();
    let mut failed = 0;
    for result in results {
        if let Err(e) = result {
            failed += 1;
            println!("Error defunding signer: {e}");
        }
    }

    if failed == 0 {
        println!("Defunding complete");
    } else {
        println!("Defunding finished: {failed} of {sent} transfers failed");
    }

    let new_balances = providers
        .evm()
        .get_balances(signer_manager.addresses())
        .await?;
    for (address, balance) in &new_balances {
        let balance = alloy_primitives::utils::format_ether(*balance);
        println!("Signer: {address:?} Balance: {balance}");
    }

    // After the balances, so a script still sees them, but it must not record a failed
    // transfer as done
    if failed > 0 {
        bail!("{failed} of {sent} defunding transfers failed");
    }
    Ok(())
}

async fn defund_signer(
    signer: SignerLease,
    chain_spec: ChainSpec,
    to: Address,
    amount: U256,
    provider: impl EvmProvider,
    da_gas_oracle: impl DAGasOracle,
    signer_args: &SignerArgs,
) -> anyhow::Result<()> {
    let (tx_hash, _) = send_defund_tx(
        &signer,
        &chain_spec,
        to,
        DefundAmount::Exact(amount),
        &provider,
        &da_gas_oracle,
        signer_args,
    )
    .await?;
    println!("Defunding transaction {tx_hash} sent");

    let tx_receipt = wait_for_defund_tx(&provider, tx_hash, signer_args).await?;

    tracing::info!("Defunding transaction {tx_hash} mined. Receipt: {tx_receipt:?}");

    Ok(())
}

/// How much a defunding transaction moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DefundAmount {
    /// A fixed amount
    Exact(U256),
    /// The key's balance at send time minus what it keeps and the most the transaction can
    /// cost. `AllBut(0)` drains the key.
    AllBut(U256),
}

/// A defunding transaction without its value, and the most it can cost the sender.
pub(super) struct DefundTx {
    tx: TransactionRequest,
    /// `gas_limit * max_fee_per_gas`, plus on OP-stack chains a reserve for the L1 data fee
    pub(super) max_cost: U256,
}

/// Build a transfer from `from` to `to` with fees and gas limit set. `value` only sizes the
/// transaction for the DA fee estimate; the caller sets the value it sends. The OP-stack L1
/// fee is only estimated for `max_cost` when `reserve_l1_fee` is set.
#[allow(clippy::too_many_arguments)]
pub(super) async fn prepare_defund_tx(
    from: Address,
    chain_spec: &ChainSpec,
    to: Address,
    value: U256,
    reserve_l1_fee: bool,
    provider: &impl EvmProvider,
    da_gas_oracle: &impl DAGasOracle,
    signer_args: &SignerArgs,
) -> anyhow::Result<DefundTx> {
    let (nonce, max_fee_per_gas, priority_fee) = utils::get_nonce_and_fees(
        &provider,
        from,
        signer_args.funding_txn_base_fee_multiplier,
        signer_args.funding_txn_priority_fee_multiplier,
    )
    .await?;

    let mut gas_limit = defund_gas_limit(chain_spec);
    let tx = TransactionRequest::default()
        .with_value(value)
        .with_chain_id(chain_spec.id)
        .with_nonce(nonce)
        .with_from(from)
        .with_to(to)
        .with_gas_limit(gas_limit)
        .with_max_fee_per_gas(max_fee_per_gas)
        .with_max_priority_fee_per_gas(priority_fee);

    // Fee the sender pays outside the gas limit: the L1 data fee on OP-stack chains
    let mut l1_fee_reserve = U256::ZERO;
    if chain_spec.include_da_gas_in_gas_limit
        || (reserve_l1_fee && chain_spec.da_pre_verification_gas)
    {
        let data = signed_bytes_for_da_estimate(&tx)?;
        let extra_data_len = data.len() / 4; // overestimate

        let block = provider
            .get_block_number()
            .await
            .context("failed to query for block number")?;

        let da_gas: u64 = da_gas_oracle
            .estimate_da_gas(
                data.into(),
                chain_spec.multicall3_address,
                block.into(),
                max_fee_per_gas,
                extra_data_len,
            )
            .await
            .context("failed to query for da gas data")?
            .0
            .try_into()
            .context("da gas overflow u64")?;

        if chain_spec.include_da_gas_in_gas_limit {
            // Arbitrum: DA is paid through the gas limit
            gas_limit += da_gas;
        } else {
            // OP stack: the oracle returns the L1 fee divided by the gas price. Twice that
            // covers an L1 fee rise before inclusion; what isn't charged stays in the key.
            l1_fee_reserve = U256::from(da_gas) * U256::from(max_fee_per_gas) * U256::from(2);
        }
    }

    Ok(DefundTx {
        tx: tx.with_gas_limit(gas_limit),
        max_cost: U256::from(gas_limit) * U256::from(max_fee_per_gas) + l1_fee_reserve,
    })
}

/// The transaction encoded with a dummy signature, to size its DA fee. Needs every EIP-1559
/// field, the gas limit included.
fn signed_bytes_for_da_estimate(tx: &TransactionRequest) -> anyhow::Result<Vec<u8>> {
    let typed = match tx.clone().build_typed_tx() {
        Ok(TypedTransaction::Eip1559(typed)) => typed,
        Ok(other) => bail!(
            "expected an EIP-1559 transaction, built {:?}",
            other.tx_type()
        ),
        Err(tx) => bail!(
            "failed to build EIP-1559 typed txn, missing {:?}",
            tx.missing_keys().err().map(|(_, missing)| missing)
        ),
    };
    let mut data = vec![];
    TxEnvelope::from(typed.into_signed(Signature::test_signature())).encode_2718(&mut data);
    Ok(data)
}

/// Sign and send one transfer from `signer` to `to`. Returns the hash and the value sent.
pub(super) async fn send_defund_tx(
    signer: &SignerLease,
    chain_spec: &ChainSpec,
    to: Address,
    amount: DefundAmount,
    provider: &impl EvmProvider,
    da_gas_oracle: &impl DAGasOracle,
    signer_args: &SignerArgs,
) -> anyhow::Result<(TxHash, U256)> {
    let from = signer.address();
    let (size_value, keep_balance) = match amount {
        DefundAmount::Exact(amount) => (amount, None),
        DefundAmount::AllBut(keep) => {
            let balance = provider
                .get_balance(from, None)
                .await
                .context("should read the key's balance")?;
            (balance, Some((keep, balance)))
        }
    };
    let DefundTx { tx, max_cost } = prepare_defund_tx(
        from,
        chain_spec,
        to,
        size_value,
        keep_balance.is_some(),
        provider,
        da_gas_oracle,
        signer_args,
    )
    .await?;
    let value = match keep_balance {
        None => size_value,
        Some((keep, balance)) => value_keeping(balance, keep, max_cost)?,
    };
    let tx = tx.with_value(value);

    let tx_bytes = signer.sign_tx_raw(tx).await?;

    let tx_hash = provider.send_raw_transaction(tx_bytes).await?;
    Ok((tx_hash, value))
}

/// Gas limit of a defunding transfer, before Arbitrum DA gas: 50,000, or the chain's
/// intrinsic gas plus a margin where that is higher (MegaETH charges 60,000 per transaction).
pub(super) fn defund_gas_limit(chain_spec: &ChainSpec) -> u64 {
    const MIN_GAS_LIMIT: u64 = 50_000;
    const MARGIN_OVER_INTRINSIC: u64 = 10_000;
    MIN_GAS_LIMIT.max(chain_spec.transaction_intrinsic_gas() as u64 + MARGIN_OVER_INTRINSIC)
}

/// What [`DefundAmount::AllBut`] sends: the balance minus `keep` and the most the
/// transaction can cost, so the key is left with at least `keep`.
pub(super) fn value_keeping(balance: U256, keep: U256, max_cost: U256) -> anyhow::Result<U256> {
    let format = alloy_primitives::utils::format_ether;
    match balance
        .checked_sub(keep)
        .and_then(|value| value.checked_sub(max_cost))
    {
        Some(value) if !value.is_zero() => Ok(value),
        _ if keep.is_zero() => bail!(
            "balance {} does not cover the transaction fee {}",
            format(balance),
            format(max_cost)
        ),
        _ => bail!(
            "balance {} does not cover {} to keep plus the transaction fee {}",
            format(balance),
            format(keep),
            format(max_cost)
        ),
    }
}

/// Wait for a defunding transaction to be mined, with the funding poll settings. A reverted
/// transaction is an error: it paid gas but moved nothing.
pub(super) async fn wait_for_defund_tx(
    provider: &impl EvmProvider,
    tx_hash: TxHash,
    signer_args: &SignerArgs,
) -> anyhow::Result<TransactionReceipt> {
    let receipt = utils::wait_for_txn(
        provider,
        tx_hash,
        signer_args.funding_txn_poll_max_retries,
        Duration::from_millis(signer_args.funding_txn_poll_interval_ms),
    )
    .await?;
    ensure_succeeded(tx_hash, receipt.status())?;
    Ok(receipt)
}

fn ensure_succeeded(tx_hash: TxHash, status: bool) -> anyhow::Result<()> {
    if !status {
        bail!("transaction {tx_hash} was mined but reverted: it paid gas and moved nothing");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::utils::parse_ether;

    use super::*;

    #[test]
    fn value_keeping_leaves_keep_and_the_max_cost() {
        let ether = |s| parse_ether(s).unwrap();
        // Drain
        assert_eq!(
            value_keeping(ether("0.1"), U256::ZERO, ether("0.0001")).unwrap(),
            ether("0.0999")
        );
        let err = value_keeping(ether("0.0001"), U256::ZERO, ether("0.0001")).unwrap_err();
        assert!(
            err.to_string()
                .contains("balance 0.000100000000000000 does not cover the transaction fee"),
            "{err}"
        );
        assert!(value_keeping(U256::ZERO, U256::ZERO, ether("0.0001")).is_err());

        // Keep fund_to
        assert_eq!(
            value_keeping(ether("0.15"), ether("0.1"), ether("0.0001")).unwrap(),
            ether("0.0499")
        );
        // A node spent from the key since the plan: nothing left above fund_to and the fee
        let err = value_keeping(ether("0.1"), ether("0.1"), ether("0.0001")).unwrap_err();
        assert!(
            err.to_string().contains(
                "balance 0.100000000000000000 does not cover 0.100000000000000000 to keep plus the transaction fee"
            ),
            "{err}"
        );
        assert!(value_keeping(ether("0.05"), ether("0.1"), ether("0.0001")).is_err());
    }

    #[test]
    fn gas_limit_covers_the_chain_intrinsic_gas() {
        let chain_spec = |intrinsic| ChainSpec {
            transaction_intrinsic_gas: intrinsic,
            ..Default::default()
        };
        assert_eq!(defund_gas_limit(&chain_spec(21_000)), 50_000);
        // MegaETH
        assert_eq!(defund_gas_limit(&chain_spec(60_000)), 70_000);
    }

    #[test]
    fn the_da_estimate_transaction_builds() {
        let tx = TransactionRequest::default()
            .with_value(parse_ether("0.11").unwrap())
            .with_chain_id(11155420)
            .with_nonce(129)
            .with_from(Address::with_last_byte(1))
            .with_to(Address::with_last_byte(2))
            .with_gas_limit(50_000)
            .with_max_fee_per_gas(2_000_000)
            .with_max_priority_fee_per_gas(1_000);
        assert!(!signed_bytes_for_da_estimate(&tx).unwrap().is_empty());

        // Without a gas limit alloy can't build it: the bug this guards against
        let mut no_gas = tx;
        no_gas.gas = None;
        let err = signed_bytes_for_da_estimate(&no_gas).unwrap_err();
        assert!(err.to_string().contains("gas_limit"), "{err}");
    }

    #[test]
    fn a_reverted_transaction_is_an_error() {
        ensure_succeeded(TxHash::ZERO, true).unwrap();
        let err = ensure_succeeded(TxHash::ZERO, false).unwrap_err();
        assert!(err.to_string().contains("mined but reverted"), "{err}");
    }
}

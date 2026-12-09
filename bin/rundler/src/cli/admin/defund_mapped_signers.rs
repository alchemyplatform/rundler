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

//! `admin defund-signers` under `--signer.layout mapping`.
//!
//! Moves the balance above `fund_to` and the transaction fee out of the selected mapped keys,
//! or with `--drain` the whole balance minus the transaction fee out of keys no pod registers: to `--to`, or by
//! default to each key's own group funding key. A dry run unless `--broadcast`. Signing uses
//! plain KMS signers for the selected keys only: no lock, no funder.

use std::{collections::HashMap, fmt::Write, io, time::Duration};

use alloy_network::ReceiptResponse;
use alloy_primitives::{Address, TxHash, U256};
use anyhow::{Context, bail};
use rundler_provider::{BlockId, EvmProvider, Providers};
use rundler_signer::{
    SigningScheme,
    mapping::{self, FundingGroup},
};
use rundler_task::TaskSpawnerExt;
use rundler_types::{EntryPointVersion, chain::ChainSpec};
use serde_json::{Map, Value, json};

use super::{
    AdminContext,
    defund_signers::{self, DefundAmount, DefundSignersArgs},
    mapped::{self, FundingKey, MappedConfig, MappedKey},
};

pub(super) async fn defund_mapped_signers(
    args: DefundSignersArgs,
    ctx: &AdminContext,
    chain_spec: &ChainSpec,
    providers: impl Providers + 'static,
    task_spawner: impl TaskSpawnerExt + 'static,
) -> anyhow::Result<()> {
    if args.count.is_some() {
        bail!("--count is not used with --signer.layout mapping; select keys with {SELECTORS}");
    }
    let fund_to = if args.drain {
        None
    } else {
        Some(args.signer_args.fund_to.context(
            "SIGNER_FUND_TO must be set: defunding keeps fund_to in each key (or pass --drain)",
        )?)
    };
    let selection = Selection {
        keys: args.keys.clone(),
        entry_points: args.entry_points.clone(),
        groups: args.groups.clone(),
        unused: args.unused,
    };
    // Check the selection before any network call
    if selection.is_empty() {
        bail!("select keys with {SELECTORS}");
    }

    let config = MappedConfig::load(&args.signer_args, ctx).await?;
    let keys = mapped::mapped_keys(&config.mapping, &config.counts);
    let selected = selection.select(&keys)?;
    if args.drain {
        check_drain(&selected)?;
    }
    let destination = match args.to {
        Some(address) => Destination::Address(address),
        None => Destination::OwnFundingKey(
            mapped::funding_keys(&config.funding_key_ids, chain_spec.id).await?,
        ),
    };

    let evm = providers.evm();
    let balances = evm
        .get_balances(selected.iter().map(|k| k.address).collect())
        .await
        .context("should read balances")?
        .into_iter()
        .collect::<HashMap<_, _>>();
    // One fee estimate for the plan; each transaction recomputes its own at send time
    let key = selected[0];
    let max_balance = balances.values().copied().max().unwrap_or_default();
    let fee_reserve = defund_signers::prepare_defund_tx(
        key.address,
        chain_spec,
        destination.for_group(key.group).0,
        max_balance,
        true,
        evm,
        providers.da_gas_oracle(),
        &args.signer_args,
    )
    .await
    .context("should estimate the transaction fee")?
    .max_cost;
    let mode = match fund_to {
        Some(fund_to) => AmountRule::KeepFundTo {
            fund_to,
            fee_reserve,
        },
        None => AmountRule::Drain { fee_reserve },
    };
    let plan = build_plan(&selected, &balances, mode, &destination);

    let out = Output { json: ctx.json };
    out.write(&plan.render(ctx.json, args.broadcast))?;
    if !args.broadcast {
        return Ok(());
    }
    let to_send = plan
        .rows
        .iter()
        .filter(|r| r.amount > U256::ZERO)
        .collect::<Vec<_>>();
    if to_send.is_empty() {
        return Ok(());
    }

    mapped::check_kms_addresses(
        &to_send.iter().map(|r| &r.key).collect::<Vec<_>>(),
        chain_spec.id,
    )
    .await?;
    let scheme = SigningScheme::AwsKms {
        key_ids: to_send.iter().map(|r| r.key.kms_key_id.clone()).collect(),
    };
    let signer_manager = rundler_signer::new_signer_manager(
        &scheme,
        false,
        chain_spec,
        evm.clone(),
        providers.da_gas_oracle().clone(),
        &task_spawner,
    )
    .await
    .context("should create KMS signers for the selected keys")?;

    let da_gas_oracle = providers.da_gas_oracle();
    let signer_args = &args.signer_args;
    let results = futures::future::join_all(to_send.iter().map(|row| async {
        let address = row.key.address;
        let result = async {
            check_no_pending_tx(evm, address).await?;
            let signer = signer_manager
                .lease_signer_by_address(&address)
                .context("should lease the key's signer")?;
            let amount = match plan.mode {
                AmountRule::KeepFundTo { fund_to, .. } => DefundAmount::AllBut(fund_to),
                AmountRule::Drain { .. } => DefundAmount::AllBut(U256::ZERO),
            };
            let (tx_hash, amount) = defund_signers::send_defund_tx(
                &signer,
                chain_spec,
                row.to,
                amount,
                evm,
                da_gas_oracle,
                signer_args,
            )
            .await?;
            out.write(
                &TxEvent::Sent {
                    address,
                    tx_hash,
                    amount,
                }
                .render(out.json),
            )?;
            let receipt = defund_signers::wait_for_defund_tx(evm, tx_hash, signer_args).await?;
            let block = receipt.block_number();
            if block.is_none() {
                eprintln!(
                    "warning: the receipt of {tx_hash} has no block number; its balance after is read at \"latest\""
                );
            }
            Ok::<_, anyhow::Error>((tx_hash, block))
        }
        .await;
        let event = match &result {
            Ok((tx_hash, _)) => TxEvent::Mined {
                address,
                tx_hash: *tx_hash,
            },
            Err(error) => TxEvent::Failed {
                address,
                error: format!("{error:#}"),
            },
        };
        out.write(&event.render(out.json))?;
        // The block the transfer was mined in, if it was
        Ok::<_, anyhow::Error>((address, result.ok().map(|(_, block)| block)))
    }))
    .await
    .into_iter()
    .collect::<anyhow::Result<Vec<_>>>()?;

    let after = futures::future::join_all(
        results
            .iter()
            .map(|(address, mined)| balance_after(evm, *address, mined.flatten())),
    )
    .await
    .into_iter()
    .collect::<anyhow::Result<Vec<_>>>()?;
    out.write(&render_balances_after(&after, ctx.json))?;

    let failed = results.iter().filter(|(_, mined)| mined.is_none()).count();
    if failed > 0 {
        bail!(
            "{failed} of {} defunding transactions failed",
            to_send.len()
        );
    }
    Ok(())
}

/// Refuse a key with a transaction waiting in the mempool. The key is in use, most likely by
/// a node, and the defunding transfer would take the same nonce: it would replace that
/// transaction or be rejected. Checked just before signing; a node can still send right
/// after, so this narrows the race but doesn't close it.
async fn check_no_pending_tx(evm: &impl EvmProvider, address: Address) -> anyhow::Result<()> {
    let (latest, pending) = tokio::try_join!(
        evm.get_transaction_count(address, None),
        evm.get_pending_transaction_count(address),
    )
    .context("should read the key's latest and pending nonces")?;
    ensure_no_pending_tx(latest, pending)
}

fn ensure_no_pending_tx(latest: u64, pending: u64) -> anyhow::Result<()> {
    if pending > latest {
        bail!(
            "skipped, nothing was sent: the key has {} pending transaction(s) (nonce {latest}, pending nonce {pending}), so something, most likely a node, is sending with it",
            pending - latest
        );
    }
    Ok(())
}

/// Writes to stdout; a closed pipe is not an error.
struct Output {
    json: bool,
}

impl Output {
    fn write(&self, output: &str) -> anyhow::Result<()> {
        mapped::write_output(&mut io::stdout().lock(), output)
    }
}

const SELECTORS: &str = "--keys, --entry-point, --group or --unused";

/// Which keys to defund. A key must match every selector that is set.
#[derive(Debug, Default)]
pub(super) struct Selection {
    /// Addresses or KMS key ids
    keys: Vec<String>,
    entry_points: Vec<EntryPointVersion>,
    groups: Vec<FundingGroup>,
    /// Only keys no pod registers
    unused: bool,
}

impl Selection {
    fn is_empty(&self) -> bool {
        self.keys.is_empty()
            && self.entry_points.is_empty()
            && self.groups.is_empty()
            && !self.unused
    }

    fn matches_key(key: &MappedKey, wanted: &str) -> bool {
        key.kms_key_id == wanted
            || wanted
                .parse::<Address>()
                .is_ok_and(|address| address == key.address)
    }

    pub(super) fn select<'a>(&self, keys: &'a [MappedKey]) -> anyhow::Result<Vec<&'a MappedKey>> {
        if self.is_empty() {
            bail!("select keys with {SELECTORS}");
        }
        for wanted in &self.keys {
            if !keys.iter().any(|key| Self::matches_key(key, wanted)) {
                bail!("--keys {wanted}: no such address or KMS key id in the signer mapping");
            }
        }
        let selected = keys
            .iter()
            .filter(|key| {
                (self.keys.is_empty() || self.keys.iter().any(|w| Self::matches_key(key, w)))
                    && (self.entry_points.is_empty()
                        || self.entry_points.contains(&key.entry_point))
                    && (self.groups.is_empty() || self.groups.contains(&key.group))
                    && (!self.unused || !key.selected)
            })
            .collect::<Vec<_>>();
        if selected.is_empty() {
            bail!("no mapped key matches the selection");
        }
        Ok(selected)
    }
}

/// `--drain` empties keys, so it refuses keys a pod registers: the pod would send with them
/// and the funder would refill them.
pub(super) fn check_drain(selected: &[&MappedKey]) -> anyhow::Result<()> {
    let in_use = selected
        .iter()
        .filter(|key| key.selected)
        .map(|key| {
            format!(
                "{}/{}/{} {}",
                mapping::entry_point_name(key.entry_point),
                key.group,
                key.position,
                key.address
            )
        })
        .collect::<Vec<_>>();
    if !in_use.is_empty() {
        bail!(
            "--drain only empties keys no pod registers (position at or above SIGNER_COUNTS), but the selection has {} that pods register: [{}]. Add --unused or narrow the selection",
            in_use.len(),
            in_use.join(", ")
        );
    }
    Ok(())
}

/// How much moves out of each key. `fee_reserve` is the estimated most a transfer can cost;
/// at send time each transaction re-reads the balance and recomputes its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AmountRule {
    /// `balance - fund_to - fee_reserve`: the key keeps at least `fund_to` after the fee
    KeepFundTo { fund_to: U256, fee_reserve: U256 },
    /// `balance - fee_reserve`
    Drain { fee_reserve: U256 },
}

impl AmountRule {
    fn amount(&self, balance: U256) -> U256 {
        match self {
            AmountRule::KeepFundTo {
                fund_to,
                fee_reserve,
            } => balance
                .saturating_sub(*fund_to)
                .saturating_sub(*fee_reserve),
            AmountRule::Drain { fee_reserve } => balance.saturating_sub(*fee_reserve),
        }
    }
}

/// Where the defunded balance goes.
#[derive(Debug)]
pub(super) enum Destination {
    /// `--to`, for every key
    Address(Address),
    /// Each key's own group funding key
    OwnFundingKey(Vec<FundingKey>),
}

impl Destination {
    fn for_group(&self, group: FundingGroup) -> (Address, Option<FundingGroup>) {
        match self {
            Destination::Address(address) => (*address, None),
            Destination::OwnFundingKey(funding) => {
                let key = funding
                    .iter()
                    .find(|f| f.group == group)
                    .expect("one funding key per group");
                (key.address, Some(group))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct PlanRow {
    key: MappedKey,
    balance: U256,
    /// See [`AmountRule`]; 0 if the key has nothing to move
    amount: U256,
    to: Address,
    /// Set when `to` is the key's own group funding key
    to_funding_group: Option<FundingGroup>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Total {
    to: Address,
    to_funding_group: Option<FundingGroup>,
    amount: U256,
    keys: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Plan {
    mode: AmountRule,
    rows: Vec<PlanRow>,
    /// Per destination, in order of first use; only keys with something to defund
    totals: Vec<Total>,
}

pub(super) fn build_plan(
    selected: &[&MappedKey],
    balances: &HashMap<Address, U256>,
    mode: AmountRule,
    destination: &Destination,
) -> Plan {
    let rows = selected
        .iter()
        .map(|key| {
            let balance = balances.get(&key.address).copied().unwrap_or_default();
            let (to, to_funding_group) = destination.for_group(key.group);
            PlanRow {
                key: (*key).clone(),
                balance,
                amount: mode.amount(balance),
                to,
                to_funding_group,
            }
        })
        .collect::<Vec<_>>();

    let mut totals: Vec<Total> = Vec::new();
    for row in rows.iter().filter(|r| r.amount > U256::ZERO) {
        match totals.iter_mut().find(|t| t.to == row.to) {
            Some(total) => {
                total.amount += row.amount;
                total.keys += 1;
            }
            None => totals.push(Total {
                to: row.to,
                to_funding_group: row.to_funding_group,
                amount: row.amount,
                keys: 1,
            }),
        }
    }

    Plan { mode, rows, totals }
}

fn destination_label(to: Address, group: Option<FundingGroup>) -> String {
    match group {
        Some(group) => format!("{to} (funding {group})"),
        None => to.to_string(),
    }
}

impl Plan {
    fn render(&self, json: bool, broadcast: bool) -> String {
        if json {
            self.render_json_lines(broadcast)
        } else {
            self.render_text(broadcast)
        }
    }

    pub(super) fn render_text(&self, broadcast: bool) -> String {
        let mut out = String::new();
        let mode = if broadcast {
            "broadcasting"
        } else {
            "dry run; pass --broadcast to send"
        };
        match self.mode {
            AmountRule::KeepFundTo {
                fund_to,
                fee_reserve,
            } => {
                let _ = writeln!(
                    out,
                    "Defund plan ({mode}). fund_to {}, fee reserve {} (estimated; each transaction recomputes it)",
                    mapped::eth(fund_to),
                    mapped::eth(fee_reserve)
                );
            }
            AmountRule::Drain { fee_reserve } => {
                let _ = writeln!(
                    out,
                    "Drain plan ({mode}). Fee reserve {} (estimated; each transaction recomputes it)",
                    mapped::eth(fee_reserve)
                );
            }
        }
        let rows = self
            .rows
            .iter()
            .map(|r| {
                vec![
                    mapping::entry_point_name(r.key.entry_point).to_string(),
                    r.key.group.to_string(),
                    r.key.position.to_string(),
                    mapped::yes_no(r.key.selected),
                    r.key.address.to_string(),
                    r.key.kms_key_id.clone(),
                    mapped::eth(r.balance),
                    mapped::eth(r.amount),
                    if r.amount > U256::ZERO {
                        destination_label(r.to, r.to_funding_group)
                    } else {
                        "nothing to defund".to_string()
                    },
                ]
            })
            .collect::<Vec<_>>();
        out.push_str(&mapped::table(
            &[
                "ENTRY POINT",
                "GROUP",
                "POS",
                "SELECTED",
                "ADDRESS",
                "KMS KEY ID",
                "BALANCE",
                "DEFUND",
                "TO",
            ],
            &rows,
        ));
        if self.totals.is_empty() {
            let limit = match self.mode {
                AmountRule::KeepFundTo { .. } => "fund_to plus the fee reserve",
                AmountRule::Drain { .. } => "the fee reserve",
            };
            let _ = writeln!(
                out,
                "Nothing to defund: every selected key is at or below {limit}."
            );
        }
        for total in &self.totals {
            let _ = writeln!(
                out,
                "Total: {} to {}, {} keys",
                mapped::eth(total.amount),
                destination_label(total.to, total.to_funding_group),
                total.keys
            );
        }
        out
    }

    pub(super) fn render_json_lines(&self, broadcast: bool) -> String {
        let mut records = Vec::new();

        let mut record = mapped::object(json!({
            "record": "defundConfig",
            "broadcast": broadcast,
            "selected": self.rows.len(),
        }));
        match self.mode {
            AmountRule::KeepFundTo {
                fund_to,
                fee_reserve,
            } => {
                record.insert("drain".to_string(), json!(false));
                mapped::insert_amount(&mut record, "fundTo", fund_to);
                mapped::insert_amount(&mut record, "feeReserve", fee_reserve);
            }
            AmountRule::Drain { fee_reserve } => {
                record.insert("drain".to_string(), json!(true));
                mapped::insert_amount(&mut record, "feeReserve", fee_reserve);
            }
        }
        records.push(record);

        for r in &self.rows {
            let mut record = mapped::object(json!({
                "record": "defundPlan",
                "entryPoint": mapping::entry_point_name(r.key.entry_point),
                "group": r.key.group.to_string(),
                "position": r.key.position,
                "selected": r.key.selected,
                "address": r.key.address.to_string(),
                "kmsKeyId": r.key.kms_key_id,
            }));
            mapped::insert_amount(&mut record, "balance", r.balance);
            mapped::insert_amount(&mut record, "amount", r.amount);
            if r.amount > U256::ZERO {
                insert_destination(&mut record, r.to, r.to_funding_group);
            }
            records.push(record);
        }

        for t in &self.totals {
            let mut record = mapped::object(json!({
                "record": "defundTotal",
                "keys": t.keys,
            }));
            insert_destination(&mut record, t.to, t.to_funding_group);
            mapped::insert_amount(&mut record, "amount", t.amount);
            records.push(record);
        }

        mapped::json_lines(records)
    }
}

fn insert_destination(record: &mut Map<String, Value>, to: Address, group: Option<FundingGroup>) {
    record.insert("to".to_string(), json!(to.to_string()));
    if let Some(group) = group {
        record.insert("toFundingGroup".to_string(), json!(group.to_string()));
    }
}

/// Progress of one defunding transaction.
#[derive(Debug)]
enum TxEvent {
    Sent {
        address: Address,
        tx_hash: TxHash,
        amount: U256,
    },
    Mined {
        address: Address,
        tx_hash: TxHash,
    },
    Failed {
        address: Address,
        error: String,
    },
}

impl TxEvent {
    fn render(&self, json: bool) -> String {
        if json {
            let record = match self {
                TxEvent::Sent {
                    address,
                    tx_hash,
                    amount,
                } => {
                    let mut record = mapped::object(json!({
                        "record": "defundTx", "address": address.to_string(),
                        "txHash": tx_hash.to_string(), "status": "sent",
                    }));
                    mapped::insert_amount(&mut record, "amount", *amount);
                    Value::Object(record)
                }
                TxEvent::Mined { address, tx_hash } => json!({
                    "record": "defundTx", "address": address.to_string(),
                    "txHash": tx_hash.to_string(), "status": "mined",
                }),
                TxEvent::Failed { address, error } => json!({
                    "record": "defundTx", "address": address.to_string(),
                    "status": "error", "error": error,
                }),
            };
            format!("{record}\n")
        } else {
            match self {
                TxEvent::Sent {
                    address,
                    tx_hash,
                    amount,
                } => format!("sent {tx_hash} from {address}: {}\n", mapped::eth(*amount)),
                TxEvent::Mined { address, tx_hash } => format!("mined {tx_hash} from {address}\n"),
                TxEvent::Failed { address, error } => format!("error from {address}: {error}\n"),
            }
        }
    }
}

/// A key's balance after its transfer.
#[derive(Debug, PartialEq, Eq)]
struct BalanceAfter {
    address: Address,
    balance: U256,
    /// The block the transfer was mined in; `None` for "latest"
    block: Option<u64>,
}

/// Tries to read a balance at the block its transfer was mined in, a second apart
const BALANCE_AT_BLOCK_ATTEMPTS: usize = 5;

/// Read the balance at the block the transfer was mined in. "latest" can be answered by a
/// node behind the one that returned the receipt and show the balance from before the
/// transfer; such a node can also not have the block yet, so the read is retried. Falls back
/// to "latest", with a warning on stderr, if the transfer failed or the reads keep failing.
async fn balance_after(
    evm: &impl EvmProvider,
    address: Address,
    mined_in: Option<u64>,
) -> anyhow::Result<BalanceAfter> {
    if let Some(block) = mined_in {
        let mut last_error = None;
        for attempt in 1..=BALANCE_AT_BLOCK_ATTEMPTS {
            match evm.get_balance(address, Some(BlockId::number(block))).await {
                Ok(balance) => {
                    return Ok(BalanceAfter {
                        address,
                        balance,
                        block: Some(block),
                    });
                }
                Err(error) => last_error = Some(error),
            }
            if attempt < BALANCE_AT_BLOCK_ATTEMPTS {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        if let Some(error) = last_error {
            // stderr: stdout carries the report, and may be filtered for records
            eprintln!(
                "warning: could not read the balance of {address} at block {block} after {BALANCE_AT_BLOCK_ATTEMPTS} attempts, showing \"latest\": {error:#}"
            );
        }
    }
    let balance = evm
        .get_balance(address, None)
        .await
        .context("should read the balance after defunding")?;
    Ok(BalanceAfter {
        address,
        balance,
        block: None,
    })
}

fn render_balances_after(balances: &[BalanceAfter], json: bool) -> String {
    let block = |b: &BalanceAfter| b.block.map_or("latest".to_string(), |n| n.to_string());
    if json {
        return mapped::json_lines(
            balances
                .iter()
                .map(|b| {
                    let mut record = mapped::object(json!({
                        "record": "balanceAfter",
                        "address": b.address.to_string(),
                    }));
                    match b.block {
                        Some(number) => record.insert("block".to_string(), json!(number)),
                        None => record.insert("block".to_string(), json!("latest")),
                    };
                    mapped::insert_amount(&mut record, "balance", b.balance);
                    record
                })
                .collect(),
        );
    }
    let rows = balances
        .iter()
        .map(|b| vec![b.address.to_string(), mapped::eth(b.balance), block(b)])
        .collect::<Vec<_>>();
    format!(
        "\nBalances after\n{}",
        mapped::table(&["ADDRESS", "BALANCE", "AT BLOCK"], &rows)
    )
}

#[cfg(test)]
mod tests {
    use alloy_primitives::utils::parse_ether;
    use rundler_signer::mapping::{SignerCounts, SignerMapping};

    use super::*;

    const GOLDEN_MAPPING: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/signer/testdata/signer-mapping.golden.json"
    ));

    fn keys() -> Vec<MappedKey> {
        let mapping = SignerMapping::from_json_str(GOLDEN_MAPPING).unwrap();
        let counts: SignerCounts = "v0.6=1,v0.7=1,v0.8=1,v0.9=1".parse().unwrap();
        mapped::mapped_keys(&mapping, &counts)
    }

    fn ether(s: &str) -> U256 {
        parse_ether(s).unwrap()
    }

    /// Keep `fund_to`, with no fee reserve so the amounts stay round
    fn keep_fund_to(fund_to: U256) -> AmountRule {
        AmountRule::KeepFundTo {
            fund_to,
            fee_reserve: U256::ZERO,
        }
    }

    fn funding() -> Vec<FundingKey> {
        FundingGroup::ALL
            .into_iter()
            .enumerate()
            .map(|(i, group)| FundingKey {
                group,
                kms_key_id: format!("funding-{group}"),
                address: Address::with_last_byte(0xf0 + i as u8),
            })
            .collect()
    }

    fn selection(
        keys: &[&str],
        entry_points: &[EntryPointVersion],
        groups: &[FundingGroup],
    ) -> Selection {
        Selection {
            keys: keys.iter().map(|k| k.to_string()).collect(),
            entry_points: entry_points.to_vec(),
            groups: groups.to_vec(),
            unused: false,
        }
    }

    #[test]
    fn selects_by_address_or_kms_key_id() {
        let keys = keys();
        let by_address = keys[3].address.to_string().to_lowercase();
        let by_kms_id = keys[5].kms_key_id.clone();
        let selected = selection(&[&by_address, &by_kms_id], &[], &[])
            .select(&keys)
            .unwrap();
        assert_eq!(selected, vec![&keys[3], &keys[5]]);
    }

    #[test]
    fn selectors_are_combined() {
        let keys = keys();
        let selected = selection(&[], &[EntryPointVersion::V0_7], &[FundingGroup::B])
            .select(&keys)
            .unwrap();
        assert_eq!(selected.len(), 2);
        assert!(
            selected
                .iter()
                .all(|k| k.entry_point == EntryPointVersion::V0_7 && k.group == FundingGroup::B)
        );

        // A key outside the filters matches nothing
        let v06_a = keys
            .iter()
            .find(|k| k.entry_point == EntryPointVersion::V0_6 && k.group == FundingGroup::A)
            .unwrap();
        let err = selection(&[&v06_a.kms_key_id], &[], &[FundingGroup::B])
            .select(&keys)
            .unwrap_err();
        assert!(err.to_string().contains("no mapped key matches"), "{err}");
    }

    #[test]
    fn rejects_unknown_keys_and_an_empty_selection() {
        let keys = keys();
        let err = selection(&["not-a-key"], &[], &[])
            .select(&keys)
            .unwrap_err();
        assert!(err.to_string().contains("--keys not-a-key"), "{err}");
        let err = Selection::default().select(&keys).unwrap_err();
        assert!(err.to_string().contains("select keys with"), "{err}");
    }

    #[test]
    fn plan_keeps_fund_to_and_defaults_to_own_funding_key() {
        let keys = keys();
        let selected = selection(&[], &[EntryPointVersion::V0_9], &[])
            .select(&keys)
            .unwrap();
        // 6 keys: two per group. Balances above, at and below fund_to.
        let mut balances = HashMap::new();
        for (i, key) in selected.iter().enumerate() {
            let balance = match i % 3 {
                0 => ether("0.11"),
                1 => ether("0.1"),
                _ => ether("0.05"),
            };
            balances.insert(key.address, balance);
        }
        let plan = build_plan(
            &selected,
            &balances,
            keep_fund_to(ether("0.1")),
            &Destination::OwnFundingKey(funding()),
        );

        for row in &plan.rows {
            let expected = balances[&row.key.address].saturating_sub(ether("0.1"));
            assert_eq!(row.amount, expected);
            assert_eq!(row.to_funding_group, Some(row.key.group));
            assert_eq!(row.to, funding()[row.key.group.index()].address);
        }
        let total_amount = plan.totals.iter().fold(U256::ZERO, |s, t| s + t.amount);
        assert_eq!(total_amount, ether("0.02"));
        assert_eq!(plan.totals.iter().map(|t| t.keys).sum::<usize>(), 2);
    }

    #[test]
    fn to_overrides_the_destination() {
        let keys = keys();
        let selected = selection(&[], &[], &[FundingGroup::A, FundingGroup::C])
            .select(&keys)
            .unwrap();
        let balances = selected
            .iter()
            .map(|k| (k.address, ether("0.3")))
            .collect::<HashMap<_, _>>();
        let to = Address::with_last_byte(0x77);
        let plan = build_plan(
            &selected,
            &balances,
            keep_fund_to(ether("0.1")),
            &Destination::Address(to),
        );
        assert!(
            plan.rows
                .iter()
                .all(|r| r.to == to && r.to_funding_group.is_none())
        );
        assert_eq!(
            plan.totals,
            vec![Total {
                to,
                to_funding_group: None,
                amount: ether("3.2"),
                keys: 16,
            }]
        );
    }

    #[test]
    fn text_output() {
        let keys = keys();
        let v09_a = keys
            .iter()
            .filter(|k| k.entry_point == EntryPointVersion::V0_9 && k.group == FundingGroup::A)
            .collect::<Vec<_>>();
        let balances = HashMap::from([
            (v09_a[0].address, ether("0.11")),
            (v09_a[1].address, ether("0.1")),
        ]);
        // The key keeps fund_to after paying the fee
        let mode = AmountRule::KeepFundTo {
            fund_to: ether("0.1"),
            fee_reserve: ether("0.001"),
        };
        let plan = build_plan(
            &v09_a,
            &balances,
            mode,
            &Destination::OwnFundingKey(funding()),
        );
        let expected = format!(
            "\
Defund plan (dry run; pass --broadcast to send). fund_to 0.1, fee reserve 0.001 (estimated; each transaction recomputes it)
ENTRY POINT  GROUP  POS  SELECTED  ADDRESS                                     KMS KEY ID                            BALANCE  DEFUND  TO
v0.9         a      0    yes       {}  {}  0.11     0.009   0x00000000000000000000000000000000000000F0 (funding a)
v0.9         a      1    no        {}  {}  0.1      0.0     nothing to defund
Total: 0.009 to 0x00000000000000000000000000000000000000F0 (funding a), 1 keys
",
            v09_a[0].address, v09_a[0].kms_key_id, v09_a[1].address, v09_a[1].kms_key_id
        );
        assert_eq!(plan.render_text(false), expected);

        let nothing = build_plan(
            &v09_a[1..],
            &balances,
            mode,
            &Destination::OwnFundingKey(funding()),
        );
        assert!(nothing.render_text(true).contains(
            "Nothing to defund: every selected key is at or below fund_to plus the fee reserve."
        ));
    }

    #[test]
    fn json_lines_are_tagged_records() {
        let keys = keys();
        let selected = selection(&[], &[EntryPointVersion::V0_7], &[])
            .select(&keys)
            .unwrap();
        let balances = selected
            .iter()
            .map(|k| (k.address, ether("0.15")))
            .collect::<HashMap<_, _>>();
        let plan = build_plan(
            &selected,
            &balances,
            keep_fund_to(ether("0.1")),
            &Destination::OwnFundingKey(funding()),
        );
        let records = plan
            .render_json_lines(true)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        // config + 6 keys + 3 destinations
        assert_eq!(records.len(), 1 + 6 + 3);
        assert_eq!(records[0]["record"], "defundConfig");
        assert_eq!(records[0]["broadcast"], true);
        assert_eq!(records[0]["fundTo"], "0.1");
        assert_eq!(records[0]["feeReserve"], "0.0");
        assert_eq!(records[0]["drain"], false);
        assert_eq!(records[1]["record"], "defundPlan");
        assert_eq!(records[1]["position"], 0);
        assert_eq!(records[1]["selected"], true);
        assert_eq!(records[2]["position"], 1);
        assert_eq!(records[2]["selected"], false);
        assert_eq!(records[1]["amount"], "0.05");
        assert_eq!(records[1]["amountWei"], "50000000000000000");
        assert_eq!(records[1]["toFundingGroup"], "a");
        assert_eq!(records[7]["record"], "defundTotal");
        assert_eq!(records[7]["keys"], 2);

        let event = TxEvent::Sent {
            address: Address::ZERO,
            tx_hash: TxHash::ZERO,
            amount: ether("0.25"),
        }
        .render(true);
        let event: Value = serde_json::from_str(event.trim()).unwrap();
        assert_eq!(event["status"], "sent");
        assert_eq!(event["amount"], "0.25");

        let event = TxEvent::Failed {
            address: Address::ZERO,
            error: "boom".to_string(),
        }
        .render(true);
        let event: Value = serde_json::from_str(event.trim()).unwrap();
        assert_eq!(event["record"], "defundTx");
        assert_eq!(event["status"], "error");
    }

    #[test]
    fn a_key_with_a_pending_transaction_is_skipped() {
        ensure_no_pending_tx(7, 7).unwrap();
        // A lagging node can report a pending nonce behind the latest one
        ensure_no_pending_tx(7, 6).unwrap();
        let err = ensure_no_pending_tx(7, 9).unwrap_err();
        assert!(
            err.to_string()
                .contains("2 pending transaction(s) (nonce 7, pending nonce 9)"),
            "{err}"
        );
    }

    #[test]
    fn balances_after_name_their_block() {
        let balances = [
            BalanceAfter {
                address: Address::with_last_byte(1),
                balance: ether("0.1"),
                block: Some(52460161),
            },
            BalanceAfter {
                address: Address::with_last_byte(2),
                balance: ether("0.11"),
                block: None,
            },
        ];
        let records = render_balances_after(&balances, true)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records[0]["record"], "balanceAfter");
        assert_eq!(records[0]["block"], 52460161);
        assert_eq!(records[0]["balance"], "0.1");
        assert_eq!(records[1]["block"], "latest");

        let text = render_balances_after(&balances, false);
        assert!(text.contains("AT BLOCK"), "{text}");
        assert!(text.contains("52460161"), "{text}");
        assert!(text.contains("latest"), "{text}");
    }

    #[test]
    fn address_check_compares_each_key() {
        let keys = keys();
        let rows = keys[..2].iter().collect::<Vec<_>>();

        mapped::check_addresses(&rows, &[keys[0].address, keys[1].address]).unwrap();

        // Swapped: the same set of addresses, but each key resolves to the other's
        let err = mapped::check_addresses(&rows, &[keys[1].address, keys[0].address]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!(
                "{} resolves to {}, the mapping says {}",
                keys[0].kms_key_id, keys[1].address, keys[0].address
            )),
            "{msg}"
        );
        assert!(msg.contains(&keys[1].kms_key_id), "{msg}");

        let wrong = Address::with_last_byte(0x99);
        let err = mapped::check_addresses(&rows, &[keys[0].address, wrong]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!(
                "{} resolves to {wrong}, the mapping says {}",
                keys[1].kms_key_id, keys[1].address
            )),
            "{msg}"
        );
        assert!(!msg.contains(&keys[0].kms_key_id), "{msg}");

        let err = mapped::check_addresses(&rows, &[keys[0].address]).unwrap_err();
        assert!(err.to_string().contains("1 addresses for 2 keys"), "{err}");
    }

    #[test]
    fn unused_selects_keys_no_pod_registers() {
        // Counts of 1: only position 0 of each (entry point, group) is registered
        let keys = keys();
        let unused = Selection {
            unused: true,
            ..Default::default()
        }
        .select(&keys)
        .unwrap();
        assert!(!unused.is_empty());
        assert!(unused.iter().all(|k| !k.selected && k.position >= 1));
        assert_eq!(unused.len(), keys.iter().filter(|k| !k.selected).count());

        // Combined with the other filters
        let v07_b_unused = Selection {
            entry_points: vec![EntryPointVersion::V0_7],
            groups: vec![FundingGroup::B],
            unused: true,
            ..Default::default()
        }
        .select(&keys)
        .unwrap();
        assert_eq!(v07_b_unused.len(), 1);
        assert_eq!(v07_b_unused[0].position, 1);

        // A registered key asked for by --keys doesn't pass --unused
        let registered = keys.iter().find(|k| k.selected).unwrap();
        let err = Selection {
            keys: vec![registered.kms_key_id.clone()],
            unused: true,
            ..Default::default()
        }
        .select(&keys)
        .unwrap_err();
        assert!(err.to_string().contains("no mapped key matches"), "{err}");
    }

    #[test]
    fn drain_refuses_registered_keys() {
        let keys = keys();
        let v07_b = selection(&[], &[EntryPointVersion::V0_7], &[FundingGroup::B])
            .select(&keys)
            .unwrap();
        let err = check_drain(&v07_b).unwrap_err().to_string();
        assert!(err.contains("has 1 that pods register"), "{err}");
        assert!(
            err.contains(&format!("v0.7/b/0 {}", v07_b[0].address)),
            "{err}"
        );
        assert!(err.contains("Add --unused"), "{err}");

        let unused = v07_b
            .iter()
            .copied()
            .filter(|k| !k.selected)
            .collect::<Vec<_>>();
        check_drain(&unused).unwrap();
    }

    #[test]
    fn drain_plan_leaves_the_fee_reserve() {
        let keys = keys();
        let unused = Selection {
            entry_points: vec![EntryPointVersion::V0_7],
            groups: vec![FundingGroup::A, FundingGroup::B],
            unused: true,
            ..Default::default()
        }
        .select(&keys)
        .unwrap();
        assert_eq!(unused.len(), 2);
        let balances = HashMap::from([
            (unused[0].address, ether("0.1")),
            (unused[1].address, ether("0.00001")),
        ]);
        let plan = build_plan(
            &unused,
            &balances,
            AmountRule::Drain {
                fee_reserve: ether("0.0001"),
            },
            &Destination::OwnFundingKey(funding()),
        );
        assert_eq!(plan.rows[0].amount, ether("0.0999"));
        // Below the reserve: nothing to move
        assert_eq!(plan.rows[1].amount, U256::ZERO);
        assert_eq!(plan.totals.len(), 1);

        let text = plan.render_text(false);
        assert!(
            text.starts_with(
                "Drain plan (dry run; pass --broadcast to send). Fee reserve 0.0001 (estimated"
            ),
            "{text}"
        );
        let config: Value =
            serde_json::from_str(plan.render_json_lines(false).lines().next().unwrap()).unwrap();
        assert_eq!(config["drain"], true);
        assert_eq!(config["feeReserve"], "0.0001");
        assert!(config.get("fundTo").is_none());

        let nothing = build_plan(
            &unused[1..],
            &balances,
            AmountRule::Drain {
                fee_reserve: ether("0.0001"),
            },
            &Destination::OwnFundingKey(funding()),
        );
        assert!(
            nothing
                .render_text(false)
                .contains("every selected key is at or below the fee reserve.")
        );
    }
}

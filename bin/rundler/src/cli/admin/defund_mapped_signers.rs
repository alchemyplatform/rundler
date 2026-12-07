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
//! Moves the balance above `fund_to` out of the selected mapped keys: to `--to`, or by
//! default to each key's own group funding key. A dry run unless `--broadcast`. Signing uses
//! plain KMS signers for the selected keys only: no lock, no funder.

use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    io,
};

use alloy_primitives::{Address, TxHash, U256};
use anyhow::{Context, bail};
use rundler_provider::{EvmProvider, Providers};
use rundler_signer::{
    SigningScheme,
    mapping::{FundingGroup, entry_point_name},
};
use rundler_task::TaskSpawnerExt;
use rundler_types::{EntryPointVersion, chain::ChainSpec};
use serde_json::{Map, Value, json};

use super::{
    AdminContext,
    defund_signers::{DefundSignersArgs, send_defund_tx, wait_for_defund_tx},
    mapped::{
        FundingKey, MappedConfig, MappedKey, eth, funding_keys, insert_amount, mapped_keys, object,
        table, write_output,
    },
};

pub(super) async fn defund_mapped_signers(
    args: DefundSignersArgs,
    ctx: &AdminContext,
    chain_spec: &ChainSpec,
    providers: impl Providers + 'static,
    task_spawner: impl TaskSpawnerExt + 'static,
) -> anyhow::Result<()> {
    if args.count.is_some() {
        bail!(
            "--count is not used with --signer.layout mapping; select keys with --keys, --entry-point or --group"
        );
    }
    let fund_to = args
        .signer_args
        .fund_to
        .context("SIGNER_FUND_TO must be set: defunding keeps fund_to in each key")?;
    let selection = Selection {
        keys: args.keys.clone(),
        entry_points: args.entry_points.clone(),
        groups: args.groups.clone(),
    };
    // Check the selection before any network call
    if selection.is_empty() {
        bail!("select keys with --keys, --entry-point or --group");
    }

    let config = MappedConfig::load(&args.signer_args, ctx).await?;
    let keys = mapped_keys(&config.mapping, &config.counts);
    let selected = selection.select(&keys)?;
    let destination = match args.to {
        Some(address) => Destination::Address(address),
        None => {
            Destination::OwnFundingKey(funding_keys(&config.funding_key_ids, chain_spec.id).await?)
        }
    };

    let evm = providers.evm();
    let balances = evm
        .get_balances(selected.iter().map(|k| k.address).collect())
        .await
        .context("should read balances")?
        .into_iter()
        .collect::<HashMap<_, _>>();
    let plan = build_plan(&selected, &balances, fund_to, &destination);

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
    check_addresses(&to_send, &signer_manager.addresses())?;

    let da_gas_oracle = providers.da_gas_oracle();
    let signer_args = &args.signer_args;
    let results = futures::future::join_all(to_send.iter().map(|row| async {
        let address = row.key.address;
        let result = async {
            let signer = signer_manager
                .lease_signer_by_address(&address)
                .context("should lease the key's signer")?;
            let tx_hash = send_defund_tx(
                &signer,
                chain_spec,
                row.to,
                row.amount,
                evm,
                da_gas_oracle,
                signer_args,
            )
            .await?;
            out.write(&TxEvent::Sent { address, tx_hash }.render(out.json))?;
            wait_for_defund_tx(evm, tx_hash, signer_args).await?;
            Ok::<_, anyhow::Error>(tx_hash)
        }
        .await;
        let event = match &result {
            Ok(tx_hash) => TxEvent::Mined {
                address,
                tx_hash: *tx_hash,
            },
            Err(error) => TxEvent::Failed {
                address,
                error: format!("{error:#}"),
            },
        };
        out.write(&event.render(out.json))?;
        Ok::<_, anyhow::Error>(result.is_ok())
    }))
    .await;

    let after = evm
        .get_balances(to_send.iter().map(|r| r.key.address).collect())
        .await
        .context("should read balances after defunding")?;
    out.write(&render_balances_after(&after, ctx.json))?;

    let mut failed = 0;
    for result in results {
        if !result? {
            failed += 1;
        }
    }
    if failed > 0 {
        bail!(
            "{failed} of {} defunding transactions failed",
            to_send.len()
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
        write_output(&mut io::stdout().lock(), output)
    }
}

/// Which keys to defund. A key must match every selector that is set.
#[derive(Debug, Default)]
pub(super) struct Selection {
    /// Addresses or KMS key ids
    keys: Vec<String>,
    entry_points: Vec<EntryPointVersion>,
    groups: Vec<FundingGroup>,
}

impl Selection {
    fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.entry_points.is_empty() && self.groups.is_empty()
    }

    fn matches_key(key: &MappedKey, wanted: &str) -> bool {
        key.kms_key_id == wanted
            || wanted
                .parse::<Address>()
                .is_ok_and(|address| address == key.address)
    }

    pub(super) fn select<'a>(&self, keys: &'a [MappedKey]) -> anyhow::Result<Vec<&'a MappedKey>> {
        if self.is_empty() {
            bail!("select keys with --keys, --entry-point or --group");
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
            })
            .collect::<Vec<_>>();
        if selected.is_empty() {
            bail!("no mapped key matches the selection");
        }
        Ok(selected)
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
    /// `balance - fund_to`, or 0 if the key is at or below `fund_to`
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
    fund_to: U256,
    rows: Vec<PlanRow>,
    /// Per destination, in order of first use; only keys with something to defund
    totals: Vec<Total>,
}

pub(super) fn build_plan(
    selected: &[&MappedKey],
    balances: &HashMap<Address, U256>,
    fund_to: U256,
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
                amount: balance.saturating_sub(fund_to),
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

    Plan {
        fund_to,
        rows,
        totals,
    }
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
        let _ = writeln!(out, "Defund plan ({mode}). fund_to {}", eth(self.fund_to));
        let rows = self
            .rows
            .iter()
            .map(|r| {
                vec![
                    entry_point_name(r.key.entry_point).to_string(),
                    r.key.group.to_string(),
                    r.key.position.to_string(),
                    r.key.address.to_string(),
                    r.key.kms_key_id.clone(),
                    eth(r.balance),
                    eth(r.amount),
                    if r.amount > U256::ZERO {
                        destination_label(r.to, r.to_funding_group)
                    } else {
                        "nothing to defund".to_string()
                    },
                ]
            })
            .collect::<Vec<_>>();
        out.push_str(&table(
            &[
                "ENTRY POINT",
                "GROUP",
                "POS",
                "ADDRESS",
                "KMS KEY ID",
                "BALANCE",
                "DEFUND",
                "TO",
            ],
            &rows,
        ));
        if self.totals.is_empty() {
            let _ = writeln!(
                out,
                "Nothing to defund: every selected key is at or below fund_to."
            );
        }
        for total in &self.totals {
            let _ = writeln!(
                out,
                "Total: {} to {}, {} keys",
                eth(total.amount),
                destination_label(total.to, total.to_funding_group),
                total.keys
            );
        }
        out
    }

    pub(super) fn render_json_lines(&self, broadcast: bool) -> String {
        let mut records = Vec::new();

        let mut record = object(json!({
            "record": "defundConfig",
            "broadcast": broadcast,
            "selected": self.rows.len(),
        }));
        insert_amount(&mut record, "fundTo", self.fund_to);
        records.push(record);

        for r in &self.rows {
            let mut record = object(json!({
                "record": "defundPlan",
                "entryPoint": entry_point_name(r.key.entry_point),
                "group": r.key.group.to_string(),
                "position": r.key.position,
                "address": r.key.address.to_string(),
                "kmsKeyId": r.key.kms_key_id,
            }));
            insert_amount(&mut record, "balance", r.balance);
            insert_amount(&mut record, "amount", r.amount);
            if r.amount > U256::ZERO {
                insert_destination(&mut record, r.to, r.to_funding_group);
            }
            records.push(record);
        }

        for t in &self.totals {
            let mut record = object(json!({
                "record": "defundTotal",
                "keys": t.keys,
            }));
            insert_destination(&mut record, t.to, t.to_funding_group);
            insert_amount(&mut record, "amount", t.amount);
            records.push(record);
        }

        json_lines(records)
    }
}

fn insert_destination(record: &mut Map<String, Value>, to: Address, group: Option<FundingGroup>) {
    record.insert("to".to_string(), json!(to.to_string()));
    if let Some(group) = group {
        record.insert("toFundingGroup".to_string(), json!(group.to_string()));
    }
}

fn json_lines(records: Vec<Map<String, Value>>) -> String {
    records
        .into_iter()
        .map(|record| format!("{}\n", Value::Object(record)))
        .collect()
}

/// Progress of one defunding transaction.
#[derive(Debug)]
enum TxEvent {
    Sent { address: Address, tx_hash: TxHash },
    Mined { address: Address, tx_hash: TxHash },
    Failed { address: Address, error: String },
}

impl TxEvent {
    fn render(&self, json: bool) -> String {
        if json {
            let record = match self {
                TxEvent::Sent { address, tx_hash } => json!({
                    "record": "defundTx", "address": address.to_string(),
                    "txHash": tx_hash.to_string(), "status": "sent",
                }),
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
                TxEvent::Sent { address, tx_hash } => format!("sent {tx_hash} from {address}\n"),
                TxEvent::Mined { address, tx_hash } => format!("mined {tx_hash} from {address}\n"),
                TxEvent::Failed { address, error } => format!("error from {address}: {error}\n"),
            }
        }
    }
}

fn render_balances_after(balances: &[(Address, U256)], json: bool) -> String {
    if json {
        return json_lines(
            balances
                .iter()
                .map(|(address, balance)| {
                    let mut record = object(json!({
                        "record": "balanceAfter",
                        "address": address.to_string(),
                    }));
                    insert_amount(&mut record, "balance", *balance);
                    record
                })
                .collect(),
        );
    }
    let rows = balances
        .iter()
        .map(|(address, balance)| vec![address.to_string(), eth(*balance)])
        .collect::<Vec<_>>();
    format!(
        "\nBalances after\n{}",
        table(&["ADDRESS", "BALANCE"], &rows)
    )
}

/// Every key to be signed for must resolve, through KMS, to the address in the mapping.
/// Otherwise the mapping is wrong for this key and nothing is sent.
pub(super) fn check_addresses(rows: &[&PlanRow], kms_addresses: &[Address]) -> anyhow::Result<()> {
    let kms = kms_addresses.iter().copied().collect::<HashSet<_>>();
    let mapped = rows.iter().map(|r| r.key.address).collect::<HashSet<_>>();
    let missing = rows
        .iter()
        .filter(|r| !kms.contains(&r.key.address))
        .map(|r| format!("{} ({})", r.key.address, r.key.kms_key_id))
        .collect::<Vec<_>>();
    let unexpected = kms_addresses
        .iter()
        .filter(|a| !mapped.contains(*a))
        .map(Address::to_string)
        .collect::<Vec<_>>();
    if !missing.is_empty() || !unexpected.is_empty() {
        bail!(
            "KMS keys don't match the signer mapping, nothing was sent. Mapped addresses without a matching KMS key: [{}]. KMS addresses not in the mapping: [{}]",
            missing.join(", "),
            unexpected.join(", ")
        );
    }
    Ok(())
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
        mapped_keys(&mapping, &counts)
    }

    fn ether(s: &str) -> U256 {
        parse_ether(s).unwrap()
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
            ether("0.1"),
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
            ether("0.1"),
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
        let plan = build_plan(
            &v09_a,
            &balances,
            ether("0.1"),
            &Destination::OwnFundingKey(funding()),
        );
        let expected = format!(
            "\
Defund plan (dry run; pass --broadcast to send). fund_to 0.1
ENTRY POINT  GROUP  POS  ADDRESS                                     KMS KEY ID                            BALANCE  DEFUND  TO
v0.9         a      0    {}  {}  0.11     0.01    0x00000000000000000000000000000000000000F0 (funding a)
v0.9         a      1    {}  {}  0.1      0.0     nothing to defund
Total: 0.01 to 0x00000000000000000000000000000000000000F0 (funding a), 1 keys
",
            v09_a[0].address, v09_a[0].kms_key_id, v09_a[1].address, v09_a[1].kms_key_id
        );
        assert_eq!(plan.render_text(false), expected);

        let nothing = build_plan(
            &v09_a[1..],
            &balances,
            ether("0.1"),
            &Destination::OwnFundingKey(funding()),
        );
        assert!(
            nothing
                .render_text(true)
                .contains("Nothing to defund: every selected key is at or below fund_to.")
        );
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
            ether("0.1"),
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
        assert_eq!(records[1]["record"], "defundPlan");
        assert_eq!(records[1]["amount"], "0.05");
        assert_eq!(records[1]["amountWei"], "50000000000000000");
        assert_eq!(records[1]["toFundingGroup"], "a");
        assert_eq!(records[7]["record"], "defundTotal");
        assert_eq!(records[7]["keys"], 2);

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
    fn address_check_needs_an_exact_match() {
        let keys = keys();
        let rows = keys[..2]
            .iter()
            .map(|key| PlanRow {
                key: key.clone(),
                balance: ether("1"),
                amount: ether("0.9"),
                to: Address::ZERO,
                to_funding_group: None,
            })
            .collect::<Vec<_>>();
        let rows = rows.iter().collect::<Vec<_>>();

        check_addresses(&rows, &[keys[1].address, keys[0].address]).unwrap();

        let wrong = Address::with_last_byte(0x99);
        let err = check_addresses(&rows, &[keys[0].address, wrong]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(&keys[1].address.to_string()), "{msg}");
        assert!(msg.contains(&wrong.to_string()), "{msg}");
    }
}

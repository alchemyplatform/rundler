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

//! `admin fund-signers` under `--signer.layout mapping`.
//!
//! Tops up the keys a node on the given funding groups registers, each group from its own
//! funding key, with the same funder a node runs. Meant to fill a group before a rollout lands
//! on it. A dry run unless `--broadcast`. It takes no lock: a node holding the group funds the
//! same keys itself.

use std::{collections::HashMap, fmt::Write, io, time::Duration};

use alloy_primitives::{Address, U256};
use anyhow::{Context, bail};
use rundler_provider::{EvmProvider, Providers};
use rundler_signer::{
    FundingSettings, SigningScheme,
    mapping::{self, FundingGroup},
};
use rundler_task::TaskSpawnerExt;
use rundler_types::{EntryPointVersion, chain::ChainSpec};
use serde_json::json;
use tokio::time::Instant;

use super::{
    AdminContext,
    fund_signers::FundSignersArgs,
    mapped::{self, FundingKey, MappedConfig, MappedKey},
};

/// How long to wait for a group's funding transactions to be mined.
const FUND_TIMEOUT: Duration = Duration::from_secs(300);

pub(super) async fn fund_mapped_signers(
    args: FundSignersArgs,
    ctx: &AdminContext,
    chain_spec: &ChainSpec,
    providers: impl Providers + 'static,
    task_spawner: impl TaskSpawnerExt + 'static,
) -> anyhow::Result<()> {
    if args.count.is_some() {
        bail!("--count is not used with --signer.layout mapping; select keys with --group");
    }
    if args.groups.is_empty() {
        bail!(
            "--group is required with --signer.layout mapping: the funding groups to fund, e.g. --group b"
        );
    }
    let fund_below = args
        .signer_args
        .fund_below
        .context("SIGNER_FUND_BELOW must be set")?;
    let fund_to = args
        .signer_args
        .fund_to
        .context("SIGNER_FUND_TO must be set")?;
    let funding_settings = args.signer_args.funding_settings()?;

    let config = MappedConfig::load(&args.signer_args, ctx).await?;
    let keys = mapped::mapped_keys(&config.mapping, &config.counts);
    let selected = select_to_fund(&keys, &args.groups, &args.entry_points)?;
    let funding = mapped::funding_keys(&config.funding_key_ids, chain_spec.id)
        .await?
        .into_iter()
        .filter(|f| args.groups.contains(&f.group))
        .collect::<Vec<_>>();

    let evm = providers.evm();
    let balances = evm
        .get_balances(
            selected
                .iter()
                .map(|k| k.address)
                .chain(funding.iter().map(|f| f.address))
                .collect(),
        )
        .await
        .context("should read balances")?
        .into_iter()
        .collect::<HashMap<_, _>>();
    let plan = build_plan(&selected, &balances, fund_below, fund_to, &funding);

    let out = Output;
    out.write(&plan.render(ctx.json, args.broadcast))?;
    if !args.broadcast {
        return Ok(());
    }

    // A group whose funding fails stops the run: its funder task may still be retrying, and
    // exiting ends it. The groups after it are listed as skipped.
    let groups = plan
        .groups
        .iter()
        .filter(|g| g.keys > 0)
        .collect::<Vec<_>>();
    let mut failed = 0;
    let mut stopped_by = None;
    let mut funded_groups = Vec::new();
    for group in &groups {
        let funding_group = group.funding_key.group;
        if let Some(failed_group) = stopped_by {
            out.write(&render_skipped(
                funding_group,
                &plan.rows_to_fund(funding_group),
                failed_group,
                ctx.json,
            ))?;
            continue;
        }
        let result = if group.shortfall > U256::ZERO {
            // Nothing was sent and no funder runs: go on with the next group
            Err(anyhow::anyhow!(
                "funding key {} has {}, needs {} for {} keys; top it up first. Nothing was sent for group {}",
                group.funding_key.address,
                mapped::eth(group.funding_balance),
                mapped::eth(group.total),
                group.keys,
                funding_group
            ))
        } else {
            let to_fund = plan
                .rows_to_fund(funding_group)
                .into_iter()
                .map(|r| &r.key)
                .collect::<Vec<_>>();
            let result = fund_group(
                &to_fund,
                &group.funding_key,
                funding_settings.clone(),
                chain_spec,
                &providers,
                &task_spawner,
            )
            .await;
            if result.is_err() {
                stopped_by = Some(funding_group);
            }
            result.map_err(|error| {
                anyhow::anyhow!(
                    "{error:#}. Stopping here, later groups are skipped. A funding transaction already sent may still land, so check the balances with list-signers"
                )
            })
        };
        if result.is_err() {
            failed += 1;
        } else {
            funded_groups.push(funding_group);
        }
        out.write(&render_result(funding_group, &result, ctx.json))?;
    }

    if !funded_groups.is_empty() {
        let addresses = plan
            .rows
            .iter()
            .filter(|r| funded_groups.contains(&r.key.group) && r.amount > U256::ZERO)
            .map(|r| r.key.address)
            .chain(
                plan.groups
                    .iter()
                    .filter(|g| funded_groups.contains(&g.funding_key.group))
                    .map(|g| g.funding_key.address),
            )
            .collect::<Vec<_>>();
        let after = evm
            .get_balances(addresses)
            .await
            .context("should read balances after funding")?;
        out.write(&render_balances_after(&after, ctx.json))?;
    }

    if failed > 0 {
        let skipped = groups.len() - failed - funded_groups.len();
        if skipped > 0 {
            bail!(
                "funding failed for {failed} of {} groups, {skipped} skipped",
                groups.len()
            );
        }
        bail!("funding failed for {failed} of {} groups", groups.len());
    }
    Ok(())
}

/// Fund `to_fund` from `funding_key` with the funder a node runs: one Multicall3 batch per
/// round, until every key is at or above `fund_below`.
async fn fund_group<P: Providers + 'static>(
    to_fund: &[&MappedKey],
    funding_key: &FundingKey,
    funding_settings: FundingSettings,
    chain_spec: &ChainSpec,
    providers: &P,
    task_spawner: &(impl TaskSpawnerExt + 'static),
) -> anyhow::Result<()> {
    let fund_below = funding_settings.fund_below_balance;
    let poll_interval = funding_settings.poll_interval;
    mapped::check_kms_addresses(to_fund, chain_spec.id).await?;
    let scheme = SigningScheme::KmsFunding {
        subkeys_by_key_id: HashMap::from([(
            funding_key.kms_key_id.clone(),
            SigningScheme::AwsKms {
                key_ids: to_fund.iter().map(|k| k.kms_key_id.clone()).collect(),
            },
        )]),
        // The only funding key is used without a lock, like the legacy admin command
        lock_settings: None,
        funding_settings,
    };
    let signer_manager = rundler_signer::new_signer_manager(
        &scheme,
        false,
        chain_spec,
        providers.evm().clone(),
        providers.da_gas_oracle().clone(),
        task_spawner,
    )
    .await
    .context("should create the funding key and the KMS signers to fund")?;

    // Wakes the funder, which reads the balances itself and funds the keys below fund_below.
    // With auto_fund off the signer statuses never say "needs funding", so
    // `wait_for_available` would return at once; wait for the balances instead.
    signer_manager.fund_signers()?;
    let addresses = to_fund.iter().map(|k| k.address).collect::<Vec<_>>();
    let deadline = Instant::now() + FUND_TIMEOUT;
    loop {
        tokio::time::sleep(poll_interval).await;
        let balances = providers
            .evm()
            .get_balances(addresses.clone())
            .await
            .context("should read the balances being funded")?;
        let below = still_below(&balances, fund_below);
        if below.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "funding did not finish within {}s: {} keys are still below fund_below ({}). Check funding key {} and the funder log lines",
                FUND_TIMEOUT.as_secs(),
                below.len(),
                below
                    .iter()
                    .map(Address::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                funding_key.address
            );
        }
    }
}

/// The keys whose balance is still below `fund_below`.
fn still_below(balances: &[(Address, U256)], fund_below: U256) -> Vec<Address> {
    balances
        .iter()
        .filter(|(_, balance)| *balance < fund_below)
        .map(|(address, _)| *address)
        .collect()
}

/// Writes to stdout; a closed pipe is not an error.
struct Output;

impl Output {
    fn write(&self, output: &str) -> anyhow::Result<()> {
        mapped::write_output(&mut io::stdout().lock(), output)
    }
}

/// The keys a node on one of `groups` registers, narrowed to `entry_points` if given, grouped
/// by funding group.
pub(super) fn select_to_fund<'a>(
    keys: &'a [MappedKey],
    groups: &[FundingGroup],
    entry_points: &[EntryPointVersion],
) -> anyhow::Result<Vec<&'a MappedKey>> {
    let mut selected = keys
        .iter()
        .filter(|k| {
            k.selected
                && groups.contains(&k.group)
                && (entry_points.is_empty() || entry_points.contains(&k.entry_point))
        })
        .collect::<Vec<_>>();
    if selected.is_empty() {
        bail!(
            "no key a node registers matches the selection; check --group, --entry-point and SIGNER_COUNTS"
        );
    }
    // Stable: keeps entry point and position order within a group
    selected.sort_by_key(|k| k.group.index());
    Ok(selected)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct FundRow {
    key: MappedKey,
    balance: U256,
    /// `fund_to - balance` if the key is below `fund_below` (and `fund_to`), else 0
    amount: U256,
}

#[derive(Debug)]
pub(super) struct GroupPlan {
    funding_key: FundingKey,
    funding_balance: U256,
    /// Sum of the amounts
    total: U256,
    /// Keys with something to fund
    keys: usize,
    /// How much the funding key lacks for `total`, gas not included
    shortfall: U256,
}

#[derive(Debug)]
pub(super) struct FundPlan {
    fund_below: U256,
    fund_to: U256,
    rows: Vec<FundRow>,
    /// In a/b/c order
    groups: Vec<GroupPlan>,
}

/// The funder's rule: a key below `fund_below` is topped up to `fund_to`.
fn amount_to_fund(balance: U256, fund_below: U256, fund_to: U256) -> U256 {
    if balance < fund_below && balance < fund_to {
        fund_to - balance
    } else {
        U256::ZERO
    }
}

pub(super) fn build_plan(
    selected: &[&MappedKey],
    balances: &HashMap<Address, U256>,
    fund_below: U256,
    fund_to: U256,
    funding: &[FundingKey],
) -> FundPlan {
    let rows = selected
        .iter()
        .map(|key| {
            let balance = balances.get(&key.address).copied().unwrap_or_default();
            FundRow {
                key: (*key).clone(),
                balance,
                amount: amount_to_fund(balance, fund_below, fund_to),
            }
        })
        .collect::<Vec<_>>();

    let mut groups = funding
        .iter()
        .map(|funding_key| {
            let to_fund = rows
                .iter()
                .filter(|r| r.key.group == funding_key.group && r.amount > U256::ZERO);
            let total = to_fund.clone().fold(U256::ZERO, |sum, r| sum + r.amount);
            let funding_balance = balances
                .get(&funding_key.address)
                .copied()
                .unwrap_or_default();
            GroupPlan {
                funding_key: funding_key.clone(),
                funding_balance,
                total,
                keys: to_fund.count(),
                shortfall: total.saturating_sub(funding_balance),
            }
        })
        .collect::<Vec<_>>();
    groups.sort_by_key(|g| g.funding_key.group.index());

    FundPlan {
        fund_below,
        fund_to,
        rows,
        groups,
    }
}

impl FundPlan {
    /// The rows of `group` with something to fund.
    fn rows_to_fund(&self, group: FundingGroup) -> Vec<&FundRow> {
        self.rows
            .iter()
            .filter(|r| r.key.group == group && r.amount > U256::ZERO)
            .collect()
    }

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
        let _ = writeln!(
            out,
            "Fund plan ({mode}). fund_below {}, fund_to {}",
            mapped::eth(self.fund_below),
            mapped::eth(self.fund_to)
        );
        for group in &self.groups {
            let funding_key = &group.funding_key;
            let _ = writeln!(
                out,
                "\nGroup {}: funding key {} ({}), balance {}",
                funding_key.group,
                funding_key.address,
                funding_key.kms_key_id,
                mapped::eth(group.funding_balance)
            );
            let rows = self
                .rows
                .iter()
                .filter(|r| r.key.group == funding_key.group)
                .map(|r| {
                    vec![
                        mapping::entry_point_name(r.key.entry_point).to_string(),
                        r.key.position.to_string(),
                        r.key.address.to_string(),
                        r.key.kms_key_id.clone(),
                        mapped::eth(r.balance),
                        if r.amount > U256::ZERO {
                            mapped::eth(r.amount)
                        } else {
                            "nothing to fund".to_string()
                        },
                    ]
                })
                .collect::<Vec<_>>();
            out.push_str(&mapped::table(
                &[
                    "ENTRY POINT",
                    "POS",
                    "ADDRESS",
                    "KMS KEY ID",
                    "BALANCE",
                    "FUND",
                ],
                &rows,
            ));
            if group.keys == 0 {
                let _ = writeln!(
                    out,
                    "Nothing to fund in group {}: every key is at or above fund_below.",
                    funding_key.group
                );
            } else if group.shortfall > U256::ZERO {
                let _ = writeln!(
                    out,
                    "Total: {} for {} keys. Funding key {} is short by {}: top it up first.",
                    mapped::eth(group.total),
                    group.keys,
                    funding_key.group,
                    mapped::eth(group.shortfall)
                );
            } else {
                let _ = writeln!(
                    out,
                    "Total: {} for {} keys, plus gas, from funding key {}.",
                    mapped::eth(group.total),
                    group.keys,
                    funding_key.group
                );
            }
        }
        out
    }

    pub(super) fn render_json_lines(&self, broadcast: bool) -> String {
        let mut records = Vec::new();

        let mut record = mapped::object(json!({
            "record": "fundConfig",
            "broadcast": broadcast,
            "groups": self.groups.iter().map(|g| g.funding_key.group.to_string()).collect::<Vec<_>>(),
            "selected": self.rows.len(),
        }));
        mapped::insert_amount(&mut record, "fundBelow", self.fund_below);
        mapped::insert_amount(&mut record, "fundTo", self.fund_to);
        records.push(record);

        for g in &self.groups {
            let mut record = mapped::object(json!({
                "record": "fundingKey",
                "group": g.funding_key.group.to_string(),
                "address": g.funding_key.address.to_string(),
                "kmsKeyId": g.funding_key.kms_key_id,
                "keys": g.keys,
            }));
            mapped::insert_amount(&mut record, "balance", g.funding_balance);
            mapped::insert_amount(&mut record, "total", g.total);
            mapped::insert_amount(&mut record, "shortfall", g.shortfall);
            records.push(record);
        }

        for r in &self.rows {
            let mut record = mapped::object(json!({
                "record": "fundPlan",
                "entryPoint": mapping::entry_point_name(r.key.entry_point),
                "group": r.key.group.to_string(),
                "position": r.key.position,
                "address": r.key.address.to_string(),
                "kmsKeyId": r.key.kms_key_id,
            }));
            mapped::insert_amount(&mut record, "balance", r.balance);
            mapped::insert_amount(&mut record, "amount", r.amount);
            records.push(record);
        }

        mapped::json_lines(records)
    }
}

fn render_result(group: FundingGroup, result: &anyhow::Result<()>, json: bool) -> String {
    if json {
        let record = match result {
            Ok(()) => {
                json!({"record": "fundResult", "group": group.to_string(), "status": "funded"})
            }
            Err(error) => json!({
                "record": "fundResult", "group": group.to_string(),
                "status": "error", "error": format!("{error:#}"),
            }),
        };
        return format!("{record}\n");
    }
    match result {
        Ok(()) => format!("Group {group}: funded\n"),
        Err(error) => format!("Group {group}: error: {error:#}\n"),
    }
}

/// A group not funded because an earlier group failed, with the transfers it would have sent.
fn render_skipped(
    group: FundingGroup,
    rows: &[&FundRow],
    failed_group: FundingGroup,
    json: bool,
) -> String {
    let total = rows.iter().fold(U256::ZERO, |sum, r| sum + r.amount);
    if json {
        let mut result = mapped::object(json!({
            "record": "fundResult",
            "group": group.to_string(),
            "status": "skipped",
            "failedGroup": failed_group.to_string(),
            "keys": rows.len(),
        }));
        mapped::insert_amount(&mut result, "total", total);
        let mut records = vec![result];
        for r in rows {
            let mut record = mapped::object(json!({
                "record": "fundSkipped",
                "entryPoint": mapping::entry_point_name(r.key.entry_point),
                "group": r.key.group.to_string(),
                "position": r.key.position,
                "address": r.key.address.to_string(),
            }));
            mapped::insert_amount(&mut record, "amount", r.amount);
            records.push(record);
        }
        return mapped::json_lines(records);
    }
    let table_rows = rows
        .iter()
        .map(|r| {
            vec![
                mapping::entry_point_name(r.key.entry_point).to_string(),
                r.key.position.to_string(),
                r.key.address.to_string(),
                mapped::eth(r.amount),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "Group {group}: skipped because group {failed_group} failed. Not sent: {} to {} keys\n{}",
        mapped::eth(total),
        rows.len(),
        mapped::table(&["ENTRY POINT", "POS", "ADDRESS", "AMOUNT"], &table_rows)
    )
}

/// Balances after funding, read at "latest".
fn render_balances_after(balances: &[(Address, U256)], json: bool) -> String {
    if json {
        return mapped::json_lines(
            balances
                .iter()
                .map(|(address, balance)| {
                    let mut record = mapped::object(json!({
                        "record": "balanceAfter",
                        "address": address.to_string(),
                        "block": "latest",
                    }));
                    mapped::insert_amount(&mut record, "balance", *balance);
                    record
                })
                .collect(),
        );
    }
    let rows = balances
        .iter()
        .map(|(address, balance)| vec![address.to_string(), mapped::eth(*balance)])
        .collect::<Vec<_>>();
    format!(
        "\nBalances after (latest)\n{}",
        mapped::table(&["ADDRESS", "BALANCE"], &rows)
    )
}

#[cfg(test)]
mod tests {
    use alloy_primitives::utils::parse_ether;
    use rundler_signer::mapping::{SignerCounts, SignerMapping};
    use serde_json::Value;

    use super::*;

    const GOLDEN_MAPPING: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/signer/testdata/signer-mapping.golden.json"
    ));

    /// Counts of 1: position 0 of each (entry point, group) is registered
    fn keys() -> Vec<MappedKey> {
        let mapping = SignerMapping::from_json_str(GOLDEN_MAPPING).unwrap();
        let counts: SignerCounts = "v0.6=1,v0.7=1,v0.8=1,v0.9=1".parse().unwrap();
        mapped::mapped_keys(&mapping, &counts)
    }

    fn ether(s: &str) -> U256 {
        parse_ether(s).unwrap()
    }

    fn funding(groups: &[FundingGroup]) -> Vec<FundingKey> {
        groups
            .iter()
            .map(|group| FundingKey {
                group: *group,
                kms_key_id: format!("funding-{group}"),
                address: Address::with_last_byte(0xf0 + group.index() as u8),
            })
            .collect()
    }

    #[test]
    fn selects_only_registered_keys_of_the_groups() {
        let keys = keys();
        let selected = select_to_fund(&keys, &[FundingGroup::C, FundingGroup::B], &[]).unwrap();
        // One registered key per entry point and group
        assert_eq!(selected.len(), 8);
        assert!(selected.iter().all(|k| k.selected && k.position == 0));
        // b before c, entry point order within a group
        assert!(selected[..4].iter().all(|k| k.group == FundingGroup::B));
        assert_eq!(selected[0].entry_point, EntryPointVersion::V0_6);
        assert_eq!(selected[3].entry_point, EntryPointVersion::V0_9);

        let v07 = select_to_fund(&keys, &[FundingGroup::B], &[EntryPointVersion::V0_7]).unwrap();
        assert_eq!(v07.len(), 1);
        assert_eq!(v07[0].entry_point, EntryPointVersion::V0_7);
    }

    #[test]
    fn nothing_registered_is_an_error() {
        let mapping = SignerMapping::from_json_str(GOLDEN_MAPPING).unwrap();
        let counts: SignerCounts = "v0.6=1,v0.7=1,v0.8=1".parse().unwrap();
        let keys = mapped::mapped_keys(&mapping, &counts);
        let err =
            select_to_fund(&keys, &[FundingGroup::B], &[EntryPointVersion::V0_9]).unwrap_err();
        assert!(err.to_string().contains("no key a node registers"), "{err}");
    }

    #[test]
    fn plan_follows_the_funder_rule_and_finds_shortfalls() {
        let keys = keys();
        let selected = select_to_fund(&keys, &[FundingGroup::B, FundingGroup::C], &[]).unwrap();
        let funding = funding(&[FundingGroup::B, FundingGroup::C]);
        let mut balances = HashMap::new();
        // Group b: below, at and above fund_below, and empty
        let b = selected
            .iter()
            .filter(|k| k.group == FundingGroup::B)
            .collect::<Vec<_>>();
        balances.insert(b[0].address, ether("0.01"));
        balances.insert(b[1].address, ether("0.05"));
        balances.insert(b[2].address, ether("0.08"));
        // b[3] has no balance entry: 0
        // Group c: all empty
        balances.insert(funding[0].address, ether("1"));
        balances.insert(funding[1].address, ether("0.25"));

        let plan = build_plan(&selected, &balances, ether("0.05"), ether("0.1"), &funding);
        let amounts = plan
            .rows
            .iter()
            .filter(|r| r.key.group == FundingGroup::B)
            .map(|r| r.amount)
            .collect::<Vec<_>>();
        assert_eq!(
            amounts,
            vec![ether("0.09"), U256::ZERO, U256::ZERO, ether("0.1")]
        );

        let (gb, gc) = (&plan.groups[0], &plan.groups[1]);
        assert_eq!(gb.funding_key.group, FundingGroup::B);
        assert_eq!(
            (gb.total, gb.keys, gb.shortfall),
            (ether("0.19"), 2, U256::ZERO)
        );
        assert_eq!(gc.funding_key.group, FundingGroup::C);
        assert_eq!(
            (gc.total, gc.keys, gc.shortfall),
            (ether("0.4"), 4, ether("0.15"))
        );
    }

    #[test]
    fn text_output() {
        let keys = keys();
        let selected =
            select_to_fund(&keys, &[FundingGroup::B], &[EntryPointVersion::V0_9]).unwrap();
        let funding = funding(&[FundingGroup::B]);
        let balances = HashMap::from([(funding[0].address, ether("0.05"))]);
        let plan = build_plan(&selected, &balances, ether("0.05"), ether("0.1"), &funding);
        let key = selected[0];
        let expected = format!(
            "\
Fund plan (dry run; pass --broadcast to send). fund_below 0.05, fund_to 0.1

Group b: funding key {} (funding-b), balance 0.05
ENTRY POINT  POS  ADDRESS                                     KMS KEY ID                            BALANCE  FUND
v0.9         0    {}  {}  0.0      0.1
Total: 0.1 for 1 keys. Funding key b is short by 0.05: top it up first.
",
            funding[0].address,
            key.address,
            key.kms_key_id
        );
        assert_eq!(plan.render_text(false), expected);

        let full = HashMap::from([(key.address, ether("0.1"))]);
        let nothing = build_plan(&selected, &full, ether("0.05"), ether("0.1"), &funding);
        assert!(
            nothing
                .render_text(false)
                .contains("Nothing to fund in group b: every key is at or above fund_below.")
        );
    }

    #[test]
    fn funding_is_done_when_no_key_is_below_fund_below() {
        let (a, b) = (Address::with_last_byte(1), Address::with_last_byte(2));
        let balances = [(a, ether("0.12")), (b, ether("0.1"))];
        assert_eq!(still_below(&balances, ether("0.12")), vec![b]);
        assert!(still_below(&balances, ether("0.1")).is_empty());
    }

    #[test]
    fn json_lines_are_tagged_records() {
        let keys = keys();
        let selected = select_to_fund(&keys, &[FundingGroup::B], &[]).unwrap();
        let funding = funding(&[FundingGroup::B]);
        let balances = HashMap::from([(funding[0].address, ether("2"))]);
        let plan = build_plan(&selected, &balances, ether("0.05"), ether("0.1"), &funding);
        let records = plan
            .render_json_lines(true)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        // config + 1 funding key + 4 keys
        assert_eq!(records.len(), 1 + 1 + 4);
        assert_eq!(records[0]["record"], "fundConfig");
        assert_eq!(records[0]["groups"], json!(["b"]));
        assert_eq!(records[0]["fundBelow"], "0.05");
        assert_eq!(records[1]["record"], "fundingKey");
        assert_eq!(records[1]["total"], "0.4");
        assert_eq!(records[1]["shortfall"], "0.0");
        assert_eq!(records[1]["keys"], 4);
        assert_eq!(records[2]["record"], "fundPlan");
        assert_eq!(records[2]["amount"], "0.1");
        assert_eq!(records[2]["amountWei"], "100000000000000000");

        let result: Value = serde_json::from_str(
            render_result(FundingGroup::B, &Err(anyhow::anyhow!("boom")), true).trim(),
        )
        .unwrap();
        assert_eq!(result["record"], "fundResult");
        assert_eq!(result["status"], "error");
        assert_eq!(result["error"], "boom");
    }

    #[test]
    fn skipped_groups_list_the_transfers_not_sent() {
        let keys = keys();
        let selected = select_to_fund(&keys, &[FundingGroup::C], &[]).unwrap();
        let funding = funding(&[FundingGroup::C]);
        let balances = HashMap::from([
            (funding[0].address, ether("2")),
            // Already at fund_to: nothing to send, so not listed
            (selected[0].address, ether("0.1")),
        ]);
        let plan = build_plan(&selected, &balances, ether("0.05"), ether("0.1"), &funding);
        let rows = plan.rows_to_fund(FundingGroup::C);
        assert_eq!(rows.len(), selected.len() - 1);

        let text = render_skipped(FundingGroup::C, &rows, FundingGroup::B, false);
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "Group c: skipped because group b failed. Not sent: {} to {} keys",
                mapped::eth(ether("0.1") * U256::from(rows.len())),
                rows.len()
            )
        );
        assert!(
            lines
                .next()
                .unwrap()
                .starts_with("ENTRY POINT  POS  ADDRESS")
        );
        for (line, row) in lines.zip(&rows) {
            assert!(line.contains(&row.key.address.to_string()), "{line}");
            assert!(line.ends_with("0.1"), "{line}");
        }
        assert!(!text.contains(&selected[0].address.to_string()), "{text}");

        let records = render_skipped(FundingGroup::C, &rows, FundingGroup::B, true)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 1 + rows.len());
        assert_eq!(records[0]["record"], "fundResult");
        assert_eq!(records[0]["status"], "skipped");
        assert_eq!(records[0]["failedGroup"], "b");
        assert_eq!(records[0]["keys"], rows.len());
        assert_eq!(records[1]["record"], "fundSkipped");
        assert_eq!(records[1]["group"], "c");
        assert_eq!(records[1]["amount"], "0.1");
        assert_eq!(records[1]["address"], rows[0].key.address.to_string());
    }
}

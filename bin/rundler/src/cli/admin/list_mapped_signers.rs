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

//! `admin list-signers` under `--signer.layout mapping`.
//!
//! Read-only: it loads the mapping, reads balances and nonces from the node and the
//! funding key addresses from KMS public keys. It never builds a signer manager, takes a
//! lock or signs anything, and it does not report which funding group a pod holds.

use std::{
    collections::HashMap,
    fmt::Write,
    io::{self, ErrorKind},
};

use alloy_primitives::{Address, U256, utils::format_ether};
use anyhow::{Context, bail};
use futures::{StreamExt, stream};
use rundler_provider::{EvmProvider, Providers};
use rundler_signer::{
    kms_key_addresses,
    mapping::{FundingGroup, SignerCounts, SignerMapping, entry_point_name},
};
use rundler_types::{EntryPointVersion, chain::ChainSpec};
use serde_json::{Map, Value, json};

use super::{AdminContext, list_signers::ListSignersArgs};
use crate::cli::json::get_json_config;

/// Nonce requests in flight at once.
const NONCE_CONCURRENCY: usize = 16;

/// Entry points in display order.
const ENTRY_POINTS: [EntryPointVersion; 4] = [
    EntryPointVersion::V0_6,
    EntryPointVersion::V0_7,
    EntryPointVersion::V0_8,
    EntryPointVersion::V0_9,
];

pub(super) async fn list_mapped_signers(
    args: ListSignersArgs,
    ctx: &AdminContext,
    chain_spec: &ChainSpec,
    providers: impl Providers,
) -> anyhow::Result<()> {
    if args.count.is_some() {
        bail!("--count is not used with --signer.layout mapping; SIGNER_COUNTS sets the counts");
    }
    let signer_args = &args.signer_args;
    let mapping_path = signer_args
        .mapping_path
        .as_deref()
        .context("SIGNER_LAYOUT=mapping requires SIGNER_MAPPING_PATH")?;
    let counts = signer_args
        .counts
        .clone()
        .context("SIGNER_LAYOUT=mapping requires SIGNER_COUNTS")?;
    let funding_key_ids = &signer_args.aws_kms_key_ids;

    let mapping = get_json_config::<SignerMapping>(mapping_path)
        .await
        .with_context(|| format!("should load signer mapping from {mapping_path}"))?;
    mapping
        .validate_against(&ctx.enabled_entry_points, &counts, funding_key_ids)
        .context("signer mapping does not match the signer configuration")?;

    let funding_addresses = kms_key_addresses(funding_key_ids.clone(), chain_spec.id)
        .await
        .context("should read the funding key addresses from KMS")?;
    let funding = FundingGroup::ALL
        .into_iter()
        .zip(funding_key_ids.iter().cloned())
        .zip(funding_addresses)
        .map(|((group, kms_key_id), address)| FundingKey {
            group,
            kms_key_id,
            address,
        })
        .collect::<Vec<_>>();

    let evm = providers.evm();
    let signer_addresses = mapping
        .signers()
        .iter()
        .map(|s| s.address)
        .collect::<Vec<_>>();
    let mut all_addresses = signer_addresses.clone();
    all_addresses.extend(funding.iter().map(|f| f.address));
    let balances = evm
        .get_balances(all_addresses)
        .await
        .context("should read balances")?
        .into_iter()
        .collect::<HashMap<_, _>>();
    let nonces = stream::iter(signer_addresses)
        .map(|address| async move {
            evm.get_transaction_count(address, None)
                .await
                .map(|nonce| (address, nonce))
        })
        .buffered(NONCE_CONCURRENCY)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<HashMap<_, _>, _>>()
        .context("should read nonces")?;

    let input = ReportInput {
        mapping_path,
        mapping: &mapping,
        counts: &counts,
        funding,
        balances,
        nonces,
        thresholds: signer_args.fund_below.zip(signer_args.fund_to),
    };
    let report = build_report(&input, &Filter::from_args(&args));
    let output = if ctx.json {
        render_json_lines(&report)
    } else {
        render_text(&report)
    };
    write_output(&mut io::stdout().lock(), &output)
}

/// Write the report. A closed pipe (for example `| head`, or `jq` exiting early) ends the
/// command quietly instead of panicking, as `print!` would.
fn write_output<W: io::Write>(out: &mut W, output: &str) -> anyhow::Result<()> {
    match out.write_all(output.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result.context("should write the report to stdout"),
    }
}

/// A funding key: the `i`th key in `SIGNER_AWS_KMS_KEY_IDS` funds group `i`.
#[derive(Debug, Clone)]
pub(super) struct FundingKey {
    group: FundingGroup,
    kms_key_id: String,
    address: Address,
}

/// Everything the report is computed from. Built by [`list_mapped_signers`] from the
/// mapping, the config and the node; kept separate so the computation needs no network.
pub(super) struct ReportInput<'a> {
    mapping_path: &'a str,
    mapping: &'a SignerMapping,
    counts: &'a SignerCounts,
    funding: Vec<FundingKey>,
    /// Balances of every mapped signer and every funding key
    balances: HashMap<Address, U256>,
    /// Nonces of every mapped signer
    nonces: HashMap<Address, u64>,
    /// `(fund_below, fund_to)`, if both are set
    thresholds: Option<(U256, U256)>,
}

/// Which rows to show.
#[derive(Debug, Default)]
pub(super) struct Filter {
    entry_points: Vec<EntryPointVersion>,
    groups: Vec<FundingGroup>,
    selected_only: bool,
    show_keys: bool,
}

impl Filter {
    fn from_args(args: &ListSignersArgs) -> Self {
        Filter {
            entry_points: args.entry_points.clone(),
            groups: args.groups.clone(),
            selected_only: args.selected_only,
            // Any filter asks for per-key rows
            show_keys: !args.mapping_only_flags().is_empty(),
        }
    }

    fn matches_group(&self, group: FundingGroup) -> bool {
        self.groups.is_empty() || self.groups.contains(&group)
    }

    fn matches(&self, entry_point: EntryPointVersion, group: FundingGroup) -> bool {
        (self.entry_points.is_empty() || self.entry_points.contains(&entry_point))
            && self.matches_group(group)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ConfigRow {
    mapping_path: String,
    keys: usize,
    counts: Vec<(EntryPointVersion, usize)>,
    thresholds: Option<(U256, U256)>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct FundingKeyRow {
    group: FundingGroup,
    kms_key_id: String,
    address: Address,
    balance: U256,
    /// What a pod that takes this group sends at startup to top up its selected keys,
    /// across all entry points. `None` without thresholds.
    fill: Option<U256>,
}

impl FundingKeyRow {
    fn short(&self) -> Option<bool> {
        self.fill.map(|fill| self.balance < fill)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SummaryRow {
    entry_point: EntryPointVersion,
    group: FundingGroup,
    keys: usize,
    selected: usize,
    never_used: usize,
    /// Selected keys the funder would top up. `None` without thresholds.
    below: Option<usize>,
    balance: U256,
    /// Sum of the selected keys' top-ups. `None` without thresholds.
    fill: Option<U256>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SignerRow {
    entry_point: EntryPointVersion,
    group: FundingGroup,
    position: usize,
    selected: bool,
    address: Address,
    kms_key_id: String,
    nonce: u64,
    balance: U256,
    /// `fund_to - balance` if the funder would top this key up, else 0. `None` without
    /// thresholds.
    top_up: Option<U256>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Report {
    config: ConfigRow,
    funding: Vec<FundingKeyRow>,
    summary: Vec<SummaryRow>,
    signers: Vec<SignerRow>,
}

/// The funder's rule (`crates/signer/src/funding.rs`): a key below both `fund_below`
/// and `fund_to` gets topped up to `fund_to`.
fn top_up(balance: U256, (fund_below, fund_to): (U256, U256)) -> U256 {
    if balance < fund_below && balance < fund_to {
        fund_to - balance
    } else {
        U256::ZERO
    }
}

pub(super) fn build_report(input: &ReportInput<'_>, filter: &Filter) -> Report {
    let balance = |address: &Address| input.balances.get(address).copied().unwrap_or_default();

    // Every mapped key with its position inside its (entry point, group), ordered by
    // entry point, group and position. Position follows file order, like
    // `SignerMapping::select`.
    let mut all = Vec::new();
    for entry_point in ENTRY_POINTS {
        let count = input.counts.get(entry_point).unwrap_or(0);
        for group in FundingGroup::ALL {
            let keys = input
                .mapping
                .signers()
                .iter()
                .filter(|s| s.entry_point == entry_point && s.group == group);
            for (position, signer) in keys.enumerate() {
                let balance = balance(&signer.address);
                all.push(SignerRow {
                    entry_point,
                    group,
                    position,
                    selected: position < count,
                    address: signer.address,
                    kms_key_id: signer.kms_key_id.clone(),
                    nonce: input.nonces.get(&signer.address).copied().unwrap_or(0),
                    balance,
                    top_up: input.thresholds.map(|t| top_up(balance, t)),
                });
            }
        }
    }

    let fill_of = |rows: &mut dyn Iterator<Item = &SignerRow>| -> Option<U256> {
        input.thresholds.map(|_| {
            rows.filter(|r| r.selected)
                .filter_map(|r| r.top_up)
                .fold(U256::ZERO, |sum, top_up| sum + top_up)
        })
    };

    let funding = input
        .funding
        .iter()
        .filter(|f| filter.matches_group(f.group))
        .map(|f| FundingKeyRow {
            group: f.group,
            kms_key_id: f.kms_key_id.clone(),
            address: f.address,
            balance: balance(&f.address),
            fill: fill_of(&mut all.iter().filter(|r| r.group == f.group)),
        })
        .collect();

    let mut summary = Vec::new();
    for entry_point in ENTRY_POINTS {
        for group in FundingGroup::ALL {
            if !filter.matches(entry_point, group) {
                continue;
            }
            let rows = all
                .iter()
                .filter(|r| r.entry_point == entry_point && r.group == group)
                .collect::<Vec<_>>();
            if rows.is_empty() {
                continue;
            }
            summary.push(SummaryRow {
                entry_point,
                group,
                keys: rows.len(),
                selected: rows.iter().filter(|r| r.selected).count(),
                never_used: rows.iter().filter(|r| r.nonce == 0).count(),
                below: input.thresholds.map(|_| {
                    rows.iter()
                        .filter(|r| r.selected && r.top_up.is_some_and(|t| t > U256::ZERO))
                        .count()
                }),
                balance: rows.iter().fold(U256::ZERO, |sum, r| sum + r.balance),
                fill: fill_of(&mut rows.iter().copied()),
            });
        }
    }

    let signers = if filter.show_keys {
        all.into_iter()
            .filter(|r| filter.matches(r.entry_point, r.group))
            .filter(|r| !filter.selected_only || r.selected)
            .collect()
    } else {
        Vec::new()
    };

    Report {
        config: ConfigRow {
            mapping_path: input.mapping_path.to_string(),
            keys: input.mapping.signers().len(),
            counts: input.counts.entries().to_vec(),
            thresholds: input.thresholds,
        },
        funding,
        summary,
        signers,
    }
}

/// Ether amount without trailing zeros, e.g. `0.1` or `0.0`.
fn eth(amount: U256) -> String {
    let formatted = format_ether(amount);
    match formatted.split_once('.') {
        Some((whole, fraction)) => {
            let fraction = fraction.trim_end_matches('0');
            if fraction.is_empty() {
                format!("{whole}.0")
            } else {
                format!("{whole}.{fraction}")
            }
        }
        None => formatted,
    }
}

fn counts_string(counts: &[(EntryPointVersion, usize)]) -> String {
    counts
        .iter()
        .map(|(ep, n)| format!("{}={n}", entry_point_name(*ep)))
        .collect::<Vec<_>>()
        .join(",")
}

/// Left-aligned columns separated by two spaces, without trailing whitespace.
fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths = headers.iter().map(|h| h.len()).collect::<Vec<_>>();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.len());
        }
    }
    let line = |cells: Vec<&str>| {
        let mut line = String::new();
        for (cell, width) in cells.iter().zip(&widths) {
            let _ = write!(line, "{cell:<width$}  ");
        }
        line.trim_end().to_string()
    };
    let mut out = line(headers.to_vec());
    out.push('\n');
    for row in rows {
        out.push_str(&line(row.iter().map(String::as_str).collect()));
        out.push('\n');
    }
    out
}

fn yes_no(value: bool) -> String {
    if value { "yes" } else { "no" }.to_string()
}

pub(super) fn render_text(report: &Report) -> String {
    let config = &report.config;
    let has_thresholds = config.thresholds.is_some();
    let mut out = String::new();

    let _ = writeln!(
        out,
        "Signer mapping {}: {} keys, counts {}",
        config.mapping_path,
        config.keys,
        counts_string(&config.counts)
    );
    match config.thresholds {
        Some((fund_below, fund_to)) => {
            let _ = writeln!(
                out,
                "fund_below {}, fund_to {}. FILL is what a pod on that group sends at startup to top up its selected keys (gas not included).",
                eth(fund_below),
                eth(fund_to)
            );
        }
        None => {
            let _ = writeln!(
                out,
                "fund_below/fund_to not set: no top-up or fill amounts."
            );
        }
    }

    let mut headers = vec!["GROUP", "KMS KEY ID", "ADDRESS", "BALANCE"];
    if has_thresholds {
        headers.extend(["FILL", ""]);
    }
    let rows = report
        .funding
        .iter()
        .map(|f| {
            let mut row = vec![
                f.group.to_string(),
                f.kms_key_id.clone(),
                f.address.to_string(),
                eth(f.balance),
            ];
            if let Some(fill) = f.fill {
                row.push(eth(fill));
                row.push(if f.short() == Some(true) { "SHORT" } else { "" }.to_string());
            }
            row
        })
        .collect::<Vec<_>>();
    let _ = write!(out, "\nFunding keys\n{}", table(&headers, &rows));

    let mut headers = vec!["ENTRY POINT", "GROUP", "KEYS", "SELECTED", "NEVER USED"];
    if has_thresholds {
        headers.push("BELOW");
    }
    headers.push("BALANCE");
    if has_thresholds {
        headers.push("FILL");
    }
    let rows = report
        .summary
        .iter()
        .map(|s| {
            let mut row = vec![
                entry_point_name(s.entry_point).to_string(),
                s.group.to_string(),
                s.keys.to_string(),
                s.selected.to_string(),
                s.never_used.to_string(),
            ];
            if let Some(below) = s.below {
                row.push(below.to_string());
            }
            row.push(eth(s.balance));
            if let Some(fill) = s.fill {
                row.push(eth(fill));
            }
            row
        })
        .collect::<Vec<_>>();
    let _ = write!(out, "\nSummary\n{}", table(&headers, &rows));

    if !report.signers.is_empty() {
        let mut headers = vec![
            "ENTRY POINT",
            "GROUP",
            "POS",
            "SELECTED",
            "ADDRESS",
            "KMS KEY ID",
            "NONCE",
            "BALANCE",
        ];
        if has_thresholds {
            headers.push("TOP UP");
        }
        let rows = report
            .signers
            .iter()
            .map(|s| {
                let mut row = vec![
                    entry_point_name(s.entry_point).to_string(),
                    s.group.to_string(),
                    s.position.to_string(),
                    yes_no(s.selected),
                    s.address.to_string(),
                    s.kms_key_id.clone(),
                    s.nonce.to_string(),
                    eth(s.balance),
                ];
                if let Some(top_up) = s.top_up {
                    row.push(eth(top_up));
                }
                row
            })
            .collect::<Vec<_>>();
        let _ = write!(out, "\nSigners\n{}", table(&headers, &rows));
    }

    out
}

/// Adds `<name>` (ether) and `<name>Wei` to `object`.
fn insert_amount(object: &mut Map<String, Value>, name: &str, amount: U256) {
    object.insert(name.to_string(), Value::String(eth(amount)));
    object.insert(format!("{name}Wei"), Value::String(amount.to_string()));
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => unreachable!("json! object literal"),
    }
}

/// One JSON object per line. Every object has a `record` field, which log lines don't,
/// so `jq 'select(.record)'` separates the output from JSON logs on stdout.
pub(super) fn render_json_lines(report: &Report) -> String {
    let config = &report.config;
    let mut records = Vec::new();

    let mut record = object(json!({
        "record": "config",
        "mappingPath": config.mapping_path,
        "keys": config.keys,
        "counts": config
            .counts
            .iter()
            .map(|(ep, n)| (entry_point_name(*ep).to_string(), json!(n)))
            .collect::<Map<_, _>>(),
    }));
    if let Some((fund_below, fund_to)) = config.thresholds {
        insert_amount(&mut record, "fundBelow", fund_below);
        insert_amount(&mut record, "fundTo", fund_to);
    }
    records.push(record);

    for f in &report.funding {
        let mut record = object(json!({
            "record": "fundingKey",
            "group": f.group.to_string(),
            "kmsKeyId": f.kms_key_id,
            "address": f.address.to_string(),
        }));
        insert_amount(&mut record, "balance", f.balance);
        if let Some(fill) = f.fill {
            insert_amount(&mut record, "fill", fill);
            record.insert("short".to_string(), json!(f.balance < fill));
        }
        records.push(record);
    }

    for s in &report.summary {
        let mut record = object(json!({
            "record": "summary",
            "entryPoint": entry_point_name(s.entry_point),
            "group": s.group.to_string(),
            "keys": s.keys,
            "selected": s.selected,
            "neverUsed": s.never_used,
        }));
        insert_amount(&mut record, "balance", s.balance);
        if let Some(below) = s.below {
            record.insert("below".to_string(), json!(below));
        }
        if let Some(fill) = s.fill {
            insert_amount(&mut record, "fill", fill);
        }
        records.push(record);
    }

    for s in &report.signers {
        let mut record = object(json!({
            "record": "signer",
            "entryPoint": entry_point_name(s.entry_point),
            "group": s.group.to_string(),
            "position": s.position,
            "selected": s.selected,
            "address": s.address.to_string(),
            "kmsKeyId": s.kms_key_id,
            "nonce": s.nonce,
        }));
        insert_amount(&mut record, "balance", s.balance);
        if let Some(top_up) = s.top_up {
            insert_amount(&mut record, "topUp", top_up);
        }
        records.push(record);
    }

    records
        .into_iter()
        .map(|record| format!("{}\n", Value::Object(record)))
        .collect()
}

#[cfg(test)]
mod tests {
    use alloy_primitives::utils::parse_ether;

    use super::*;

    const GOLDEN_MAPPING: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/signer/testdata/signer-mapping.golden.json"
    ));

    fn mapping() -> SignerMapping {
        SignerMapping::from_json_str(GOLDEN_MAPPING).unwrap()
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

    /// Keys of `(entry_point, group)` in file order.
    fn keys_of(
        mapping: &SignerMapping,
        entry_point: EntryPointVersion,
        group: FundingGroup,
    ) -> Vec<Address> {
        mapping
            .signers()
            .iter()
            .filter(|s| s.entry_point == entry_point && s.group == group)
            .map(|s| s.address)
            .collect()
    }

    struct Fixture {
        mapping: SignerMapping,
        counts: SignerCounts,
        balances: HashMap<Address, U256>,
        nonces: HashMap<Address, u64>,
        thresholds: Option<(U256, U256)>,
    }

    impl Fixture {
        /// Golden mapping (2 keys per entry point and group), one selected key per entry
        /// point, every key and funding key holding 1 ether, every key used once.
        fn new() -> Self {
            let mapping = mapping();
            let mut balances = HashMap::new();
            let mut nonces = HashMap::new();
            for signer in mapping.signers() {
                balances.insert(signer.address, ether("1"));
                nonces.insert(signer.address, 1);
            }
            for f in funding() {
                balances.insert(f.address, ether("1"));
            }
            Fixture {
                mapping,
                counts: "v0.6=1,v0.7=1,v0.8=1,v0.9=1".parse().unwrap(),
                balances,
                nonces,
                thresholds: Some((ether("0.05"), ether("0.1"))),
            }
        }

        fn report(&self, filter: &Filter) -> Report {
            build_report(
                &ReportInput {
                    mapping_path: "mapping.json",
                    mapping: &self.mapping,
                    counts: &self.counts,
                    funding: funding(),
                    balances: self.balances.clone(),
                    nonces: self.nonces.clone(),
                    thresholds: self.thresholds,
                },
                filter,
            )
        }
    }

    fn all_keys() -> Filter {
        Filter {
            show_keys: true,
            ..Filter::default()
        }
    }

    #[test]
    fn positions_and_selection_follow_file_order() {
        let fixture = Fixture::new();
        let report = fixture.report(&all_keys());
        assert_eq!(report.signers.len(), 24);

        let v07_b = keys_of(&fixture.mapping, EntryPointVersion::V0_7, FundingGroup::B);
        let rows = report
            .signers
            .iter()
            .filter(|r| r.entry_point == EntryPointVersion::V0_7 && r.group == FundingGroup::B)
            .collect::<Vec<_>>();
        assert_eq!(
            rows.iter()
                .map(|r| (r.position, r.address, r.selected))
                .collect::<Vec<_>>(),
            vec![(0, v07_b[0], true), (1, v07_b[1], false)]
        );
    }

    #[test]
    fn entry_point_without_count_is_never_selected() {
        let mut fixture = Fixture::new();
        fixture.counts = "v0.7=2".parse().unwrap();
        let report = fixture.report(&all_keys());
        for row in &report.signers {
            assert_eq!(
                row.selected,
                row.entry_point == EntryPointVersion::V0_7,
                "{row:?}"
            );
        }
        let v06 = report
            .summary
            .iter()
            .find(|s| s.entry_point == EntryPointVersion::V0_6)
            .unwrap();
        assert_eq!((v06.keys, v06.selected), (2, 0));
    }

    #[test]
    fn top_up_follows_the_funder_rule() {
        let thresholds = (ether("0.05"), ether("0.1"));
        assert_eq!(top_up(U256::ZERO, thresholds), ether("0.1"));
        assert_eq!(top_up(ether("0.04"), thresholds), ether("0.06"));
        assert_eq!(top_up(ether("0.05"), thresholds), U256::ZERO);
        assert_eq!(top_up(ether("0.1"), thresholds), U256::ZERO);
        assert_eq!(top_up(ether("2"), thresholds), U256::ZERO);
        // fund_below above fund_to: the funder still never sends more than fund_to
        assert_eq!(top_up(ether("0.2"), (ether("1"), ether("0.1"))), U256::ZERO);
    }

    #[test]
    fn fill_sums_only_selected_keys_of_the_group() {
        let mut fixture = Fixture::new();
        // Group b: empty keys. v0.7 b position 0 is selected, position 1 is not.
        for entry_point in ENTRY_POINTS {
            for address in keys_of(&fixture.mapping, entry_point, FundingGroup::B) {
                fixture.balances.insert(address, U256::ZERO);
                fixture.nonces.insert(address, 0);
            }
        }
        let funding_b = funding()[1].address;
        fixture.balances.insert(funding_b, ether("0.3"));

        let report = fixture.report(&Filter::default());

        let b = report
            .funding
            .iter()
            .find(|f| f.group == FundingGroup::B)
            .unwrap();
        // 4 selected keys (one per entry point) × 0.1
        assert_eq!(b.fill, Some(ether("0.4")));
        assert_eq!(b.short(), Some(true));
        let a = report
            .funding
            .iter()
            .find(|f| f.group == FundingGroup::A)
            .unwrap();
        assert_eq!(a.fill, Some(U256::ZERO));
        assert_eq!(a.short(), Some(false));

        let v07_b = report
            .summary
            .iter()
            .find(|s| s.entry_point == EntryPointVersion::V0_7 && s.group == FundingGroup::B)
            .unwrap();
        assert_eq!(
            (
                v07_b.keys,
                v07_b.selected,
                v07_b.never_used,
                v07_b.below,
                v07_b.fill
            ),
            (2, 1, 2, Some(1), Some(ether("0.1")))
        );
        // Rows only on request
        assert!(report.signers.is_empty());
    }

    #[test]
    fn no_thresholds_means_no_fill() {
        let mut fixture = Fixture::new();
        fixture.thresholds = None;
        let report = fixture.report(&all_keys());
        assert!(report.funding.iter().all(|f| f.fill.is_none()));
        assert!(
            report
                .summary
                .iter()
                .all(|s| s.fill.is_none() && s.below.is_none())
        );
        assert!(report.signers.iter().all(|s| s.top_up.is_none()));

        let json = render_json_lines(&report);
        for key in [
            "\"fill\"",
            "\"topUp\"",
            "\"below\"",
            "\"short\"",
            "\"fundTo\"",
        ] {
            assert!(!json.contains(key), "{key} in {json}");
        }
        assert!(!render_text(&report).contains("FILL"));
    }

    #[test]
    fn filters_select_rows() {
        let fixture = Fixture::new();
        let report = fixture.report(&Filter {
            entry_points: vec![EntryPointVersion::V0_7],
            groups: vec![FundingGroup::B],
            selected_only: true,
            show_keys: true,
        });
        assert_eq!(
            report.funding.iter().map(|f| f.group).collect::<Vec<_>>(),
            vec![FundingGroup::B]
        );
        assert_eq!(report.summary.len(), 1);
        assert_eq!(report.signers.len(), 1);
        let row = &report.signers[0];
        assert_eq!(
            (row.entry_point, row.group, row.position, row.selected),
            (EntryPointVersion::V0_7, FundingGroup::B, 0, true)
        );
        // The funding key's fill still covers all entry points of its group
        assert_eq!(report.funding[0].fill, Some(U256::ZERO));
    }

    #[test]
    fn json_lines_are_tagged_records() {
        let fixture = Fixture::new();
        let report = fixture.report(&all_keys());
        let output = render_json_lines(&report);
        let records = output
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        // config + 3 funding keys + 12 summary rows + 24 signers
        assert_eq!(records.len(), 1 + 3 + 12 + 24);
        assert_eq!(records[0]["record"], "config");
        assert_eq!(records[0]["counts"]["v0.7"], 1);
        assert_eq!(records[0]["fundTo"], "0.1");
        assert_eq!(records[1]["record"], "fundingKey");
        assert_eq!(records[1]["balance"], "1.0");
        assert_eq!(records[1]["balanceWei"], "1000000000000000000");
        assert_eq!(records[1]["short"], false);
        assert_eq!(records[4]["record"], "summary");
        assert_eq!(records[16]["record"], "signer");
        assert!(records[16]["topUp"].is_string());
    }

    #[test]
    fn text_output() {
        let mut fixture = Fixture::new();
        fixture.counts = "v0.7=1".parse().unwrap();
        let report = fixture.report(&Filter {
            entry_points: vec![EntryPointVersion::V0_7],
            groups: vec![FundingGroup::A],
            selected_only: false,
            show_keys: true,
        });
        let v07_a = keys_of(&fixture.mapping, EntryPointVersion::V0_7, FundingGroup::A);
        let expected = format!(
            "\
Signer mapping mapping.json: 24 keys, counts v0.7=1
fund_below 0.05, fund_to 0.1. FILL is what a pod on that group sends at startup to top up its selected keys (gas not included).

Funding keys
GROUP  KMS KEY ID  ADDRESS                                     BALANCE  FILL
a      funding-a   0x00000000000000000000000000000000000000F0  1.0      0.0

Summary
ENTRY POINT  GROUP  KEYS  SELECTED  NEVER USED  BELOW  BALANCE  FILL
v0.7         a      2     1         0           0      2.0      0.0

Signers
ENTRY POINT  GROUP  POS  SELECTED  ADDRESS                                     KMS KEY ID                            NONCE  BALANCE  TOP UP
v0.7         a      0    yes       {}  00000000-0000-4000-8000-000000000000  1      1.0      0.0
v0.7         a      1    no        {}  00000000-0000-4000-8000-000000000004  1      1.0      0.0
",
            v07_a[0], v07_a[1]
        );
        assert_eq!(render_text(&report), expected);
    }

    #[test]
    fn eth_trims_trailing_zeros() {
        assert_eq!(eth(U256::ZERO), "0.0");
        assert_eq!(eth(ether("1")), "1.0");
        assert_eq!(eth(ether("0.05")), "0.05");
        assert_eq!(eth(U256::from(1)), "0.000000000000000001");
    }

    /// A writer whose writes fail with `kind`.
    struct FailingWriter(ErrorKind);

    impl io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(self.0))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_output_ignores_a_closed_pipe_only() {
        let mut out = Vec::new();
        write_output(&mut out, "line\n").unwrap();
        assert_eq!(out, b"line\n");

        write_output(&mut FailingWriter(ErrorKind::BrokenPipe), "line\n").unwrap();

        let err =
            write_output(&mut FailingWriter(ErrorKind::PermissionDenied), "line\n").unwrap_err();
        assert!(err.to_string().contains("should write the report"), "{err}");
    }
}

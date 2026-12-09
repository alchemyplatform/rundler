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

//! Shared pieces of the admin signer commands under `--signer.layout mapping`: loading and
//! checking the mapping config, each key's position, the funding keys, and output helpers.

use std::{
    fmt::Write,
    io::{self, ErrorKind},
};

use alloy_primitives::{Address, U256, utils};
use anyhow::{Context, bail};
use rundler_signer::mapping::{FundingGroup, SignerCounts, SignerMapping};
use rundler_types::EntryPointVersion;
use serde_json::{Map, Value};

use super::AdminContext;
use crate::cli::{json, signer::SignerArgs};

/// Entry points in display order.
pub(super) const ENTRY_POINTS: [EntryPointVersion; 4] = [
    EntryPointVersion::V0_6,
    EntryPointVersion::V0_7,
    EntryPointVersion::V0_8,
    EntryPointVersion::V0_9,
];

/// The mapping settings of a deployment, loaded and checked like a node does at startup.
pub(super) struct MappedConfig {
    pub(super) mapping_path: String,
    pub(super) mapping: SignerMapping,
    pub(super) counts: SignerCounts,
    /// Funding key ids; position 0/1/2 is funding group a/b/c
    pub(super) funding_key_ids: Vec<String>,
}

impl MappedConfig {
    /// Load the mapping from `SIGNER_MAPPING_PATH` and check it against `SIGNER_COUNTS`,
    /// the funding keys and the enabled entry points.
    pub(super) async fn load(
        signer_args: &SignerArgs,
        ctx: &AdminContext,
    ) -> anyhow::Result<MappedConfig> {
        let mapping_path = signer_args
            .mapping_path
            .clone()
            .context("SIGNER_LAYOUT=mapping requires SIGNER_MAPPING_PATH")?;
        let counts = signer_args
            .counts
            .clone()
            .context("SIGNER_LAYOUT=mapping requires SIGNER_COUNTS")?;
        let funding_key_ids = signer_args.aws_kms_key_ids.clone();

        let mapping = json::get_json_config::<SignerMapping>(&mapping_path)
            .await
            .with_context(|| format!("should load signer mapping from {mapping_path}"))?;
        mapping
            .validate_against(&ctx.enabled_entry_points, &counts, &funding_key_ids)
            .context("signer mapping does not match the signer configuration")?;

        Ok(MappedConfig {
            mapping_path,
            mapping,
            counts,
            funding_key_ids,
        })
    }
}

/// One mapped key with its place in the layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MappedKey {
    pub(super) entry_point: EntryPointVersion,
    pub(super) group: FundingGroup,
    /// Index within its (entry point, group), in file order
    pub(super) position: usize,
    /// Whether a node holding `group` registers this key (`position < SIGNER_COUNTS[ep]`)
    pub(super) selected: bool,
    pub(super) address: Address,
    pub(super) kms_key_id: String,
}

/// Every mapped key, ordered by entry point, group and position. Position follows file
/// order, like `SignerMapping::select`.
pub(super) fn mapped_keys(mapping: &SignerMapping, counts: &SignerCounts) -> Vec<MappedKey> {
    let mut keys = Vec::new();
    for entry_point in ENTRY_POINTS {
        let count = counts.get(entry_point).unwrap_or(0);
        for group in FundingGroup::ALL {
            let signers = mapping
                .signers()
                .iter()
                .filter(|s| s.entry_point == entry_point && s.group == group);
            for (position, signer) in signers.enumerate() {
                keys.push(MappedKey {
                    entry_point,
                    group,
                    position,
                    selected: position < count,
                    address: signer.address,
                    kms_key_id: signer.kms_key_id.clone(),
                });
            }
        }
    }
    keys
}

/// A funding key: the `i`th key in `SIGNER_AWS_KMS_KEY_IDS` funds group `i`.
#[derive(Debug, Clone)]
pub(super) struct FundingKey {
    pub(super) group: FundingGroup,
    pub(super) kms_key_id: String,
    pub(super) address: Address,
}

/// The funding keys with their addresses, read from their KMS public keys.
pub(super) async fn funding_keys(
    funding_key_ids: &[String],
    chain_id: u64,
) -> anyhow::Result<Vec<FundingKey>> {
    let addresses = rundler_signer::kms_key_addresses(funding_key_ids.to_vec(), chain_id)
        .await
        .context("should read the funding key addresses from KMS")?;
    Ok(FundingGroup::ALL
        .into_iter()
        .zip(funding_key_ids.iter().cloned())
        .zip(addresses)
        .map(|((group, kms_key_id), address)| FundingKey {
            group,
            kms_key_id,
            address,
        })
        .collect())
}

/// Write the report. A closed pipe (for example `| head`, or `jq` exiting early) ends the
/// command quietly instead of panicking, as `print!` would.
pub(super) fn write_output<W: io::Write>(out: &mut W, output: &str) -> anyhow::Result<()> {
    match out.write_all(output.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result.context("should write the report to stdout"),
    }
}

/// Ether amount without trailing zeros, e.g. `0.1` or `0.0`.
pub(super) fn eth(amount: U256) -> String {
    let formatted = utils::format_ether(amount);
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

pub(super) fn yes_no(value: bool) -> String {
    if value { "yes" } else { "no" }.to_string()
}

/// Left-aligned columns separated by two spaces, without trailing whitespace.
pub(super) fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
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

/// Adds `<name>` (ether) and `<name>Wei` to `object`.
pub(super) fn insert_amount(object: &mut Map<String, Value>, name: &str, amount: U256) {
    object.insert(name.to_string(), Value::String(eth(amount)));
    object.insert(format!("{name}Wei"), Value::String(amount.to_string()));
}

/// One JSON object per line.
pub(super) fn json_lines(records: Vec<Map<String, Value>>) -> String {
    records
        .into_iter()
        .map(|record| format!("{}\n", Value::Object(record)))
        .collect()
}

/// Every key to be signed for or funded must resolve, through KMS, to its own address in the
/// mapping. Otherwise the mapping is wrong for this key and nothing is sent. Reads each key's
/// address from its KMS public key (`kms:GetPublicKey`); run it before creating signers.
pub(super) async fn check_kms_addresses(keys: &[&MappedKey], chain_id: u64) -> anyhow::Result<()> {
    let kms_addresses = rundler_signer::kms_key_addresses(
        keys.iter().map(|k| k.kms_key_id.clone()).collect(),
        chain_id,
    )
    .await
    .context("should read the keys' addresses from KMS")?;
    check_addresses(keys, &kms_addresses)
}

/// Compares key by key: `kms_addresses[i]` is the address the KMS key of `keys[i]` resolves
/// to. Two keys with swapped addresses in the mapping fail, as they do at node startup.
pub(super) fn check_addresses(
    keys: &[&MappedKey],
    kms_addresses: &[Address],
) -> anyhow::Result<()> {
    if keys.len() != kms_addresses.len() {
        bail!(
            "KMS returned {} addresses for {} keys, nothing was sent",
            kms_addresses.len(),
            keys.len()
        );
    }
    let mismatched = keys
        .iter()
        .zip(kms_addresses)
        .filter(|(key, kms)| key.address != **kms)
        .map(|(key, kms)| {
            format!(
                "{} resolves to {kms}, the mapping says {}",
                key.kms_key_id, key.address
            )
        })
        .collect::<Vec<_>>();
    if !mismatched.is_empty() {
        bail!(
            "KMS keys don't match the signer mapping, nothing was sent: [{}]",
            mismatched.join("; ")
        );
    }
    Ok(())
}

pub(super) fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => unreachable!("json! object literal"),
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::utils::parse_ether;

    use super::*;

    fn ether(s: &str) -> U256 {
        parse_ether(s).unwrap()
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

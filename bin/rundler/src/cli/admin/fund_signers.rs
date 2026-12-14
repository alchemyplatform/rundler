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

use alloy_primitives::U256;
use anyhow::Context;
use clap::Args;
use rundler_provider::{EvmProvider, Providers};
use rundler_signer::{SigningScheme, mapping::FundingGroup};
use rundler_task::TaskSpawnerExt;
use rundler_types::{EntryPointVersion, chain::ChainSpec};

use crate::cli::signer::SignerArgs;

#[derive(Debug, Args)]
pub(super) struct FundSignersArgs {
    /// The number of signers to fund
    #[arg(short, long)]
    pub(super) count: Option<usize>,

    /// Signer arguments
    #[command(flatten)]
    pub(super) signer_args: SignerArgs,

    /// Broadcast the funding transaction
    #[arg(short, long)]
    pub(super) broadcast: bool,

    /// Mapping layout only, required there: fund the keys a node on these funding groups
    /// registers, each group from its own funding key, e.g. `b` or `b,c`
    #[arg(long = "group", value_delimiter = ',')]
    pub(super) groups: Vec<FundingGroup>,

    /// Mapping layout only: fund only keys of these entry points, e.g. `v0.6,v0.7`
    #[arg(long = "entry-point", value_delimiter = ',')]
    pub(super) entry_points: Vec<EntryPointVersion>,
}

impl FundSignersArgs {
    /// The flags that only apply to `--signer.layout mapping`.
    pub(super) fn mapping_only_flags(&self) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if !self.groups.is_empty() {
            flags.push("--group");
        }
        if !self.entry_points.is_empty() {
            flags.push("--entry-point");
        }
        flags
    }
}

pub(super) async fn fund_signers(
    args: FundSignersArgs,
    chain_spec: ChainSpec,
    providers: impl Providers + 'static,
    task_spawner: impl TaskSpawnerExt + 'static,
) -> anyhow::Result<()> {
    let mapping_only = args.mapping_only_flags();
    if !mapping_only.is_empty() {
        anyhow::bail!(
            "{}: only supported with --signer.layout mapping",
            mapping_only.join(", ")
        );
    }
    let signing_scheme = args.signer_args.signing_scheme(args.count)?;
    if !signing_scheme.supports_funding() {
        anyhow::bail!("Signing scheme does not support funding");
    }
    let Some(fund_below) = args.signer_args.fund_below else {
        anyhow::bail!("Fund below balance not set");
    };
    let Some(fund_to) = args.signer_args.fund_to else {
        anyhow::bail!("Fund to balance not set");
    };
    if let SigningScheme::KmsFunding {
        subkeys_by_key_id, ..
    } = &signing_scheme
        && subkeys_by_key_id.len() > 1
    {
        anyhow::bail!("Only one key ID with mnemonic is supported for funding");
    }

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
    for (address, balance) in &balances {
        if *balance < fund_below && *balance < fund_to {
            let to_fund = fund_to - balance;
            let balance = alloy_primitives::utils::format_ether(*balance);
            let to_fund_str = alloy_primitives::utils::format_ether(to_fund);
            println!("Signer: {address:?} Balance: {balance} To fund: {to_fund_str}");
            total += to_fund;
        }
    }

    println!(
        "Total to fund: {}",
        alloy_primitives::utils::format_ether(total)
    );

    if !args.broadcast {
        return Ok(());
    }

    let count = signer_manager.addresses().len();
    println!("Waiting for {count} signers to be funded...");
    signer_manager
        .fund_signers()
        .context("Failed to fund signers")?;
    let _ = signer_manager.wait_for_available(count).await;
    println!("All signers funded");

    let new_balances = providers
        .evm()
        .get_balances(signer_manager.addresses())
        .await?;

    for (address, balance) in new_balances {
        let eth_string = alloy_primitives::utils::format_ether(balance);
        println!("Signer: {address:?} Balance: {eth_string}");
    }

    Ok(())
}

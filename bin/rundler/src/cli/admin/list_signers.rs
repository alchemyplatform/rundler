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

use anyhow::bail;
use clap::Args;
use rundler_provider::{EvmProvider, Providers};
use rundler_signer::mapping::FundingGroup;
use rundler_task::TaskSpawnerExt;
use rundler_types::{EntryPointVersion, chain::ChainSpec};

use crate::cli::signer::SignerArgs;

#[derive(Debug, Args)]
pub(super) struct ListSignersArgs {
    /// The number of signers to list
    #[arg(short, long)]
    pub(super) count: Option<usize>,

    /// Mapping layout only: list only these entry points, e.g. `v0.6,v0.7`
    #[arg(long = "entry-point", value_delimiter = ',')]
    pub(super) entry_points: Vec<EntryPointVersion>,

    /// Mapping layout only: list only these funding groups, e.g. `a,b`
    #[arg(long = "group", value_delimiter = ',')]
    pub(super) groups: Vec<FundingGroup>,

    /// Mapping layout only: list only the keys a pod on their group registers
    #[arg(long = "selected-only")]
    pub(super) selected_only: bool,

    /// Mapping layout only: list every key, not only the funding keys and the summary
    #[arg(long = "keys")]
    pub(super) keys: bool,

    /// Signer arguments
    #[command(flatten)]
    pub(super) signer_args: SignerArgs,
}

impl ListSignersArgs {
    /// The flags that only apply to `--signer.layout mapping`.
    pub(super) fn mapping_only_flags(&self) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if !self.entry_points.is_empty() {
            flags.push("--entry-point");
        }
        if !self.groups.is_empty() {
            flags.push("--group");
        }
        if self.selected_only {
            flags.push("--selected-only");
        }
        if self.keys {
            flags.push("--keys");
        }
        flags
    }
}

pub(super) async fn list_signers(
    args: ListSignersArgs,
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

    println!("Listing signers...");

    let balances = providers
        .evm()
        .get_balances(signer_manager.addresses())
        .await?;

    for (address, balance) in balances {
        let eth_string = alloy_primitives::utils::format_ether(balance);
        println!("Signer: {address:?} Balance: {eth_string}");
    }

    Ok(())
}

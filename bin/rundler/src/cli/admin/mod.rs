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
use clap::{Parser, Subcommand};
use rundler_provider::Providers;
use rundler_task::TaskSpawnerExt;
use rundler_types::{EntryPointVersion, chain::ChainSpec};

use crate::cli::signer::{SignerArgs, SignerLayout};

mod defund_mapped_signers;
mod defund_signers;
mod fund_signers;
mod list_mapped_signers;
mod list_signers;
mod mapped;

#[derive(Debug, Parser)]
pub(crate) struct AdminCliArgs {
    #[clap(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::enum_variant_names)]
enum Command {
    /// List all signers
    #[command(name = "list-signers")]
    ListSigners(list_signers::ListSignersArgs),
    /// Fund signers
    #[command(name = "fund-signers")]
    FundSigners(fund_signers::FundSignersArgs),
    /// Defund signers
    #[command(name = "defund-signers")]
    DefundSigners(defund_signers::DefundSignersArgs),
}

/// Settings from the common and logging options that the admin commands use.
pub(crate) struct AdminContext {
    /// Enabled entry points, to check the signer mapping against
    pub(crate) enabled_entry_points: Vec<EntryPointVersion>,
    /// Print JSON instead of text (`--log.json`)
    pub(crate) json: bool,
}

/// `fund-signers` only builds the legacy signing scheme. Under the mapping layout it would
/// act on the legacy key chunks instead of the mapped keys, so it refuses to run.
fn ensure_legacy_layout(command: &str, signer_args: &SignerArgs) -> anyhow::Result<()> {
    if signer_args.layout == SignerLayout::Mapping {
        bail!(
            "{command} does not support SIGNER_LAYOUT=mapping yet; it only knows the legacy signer layout"
        );
    }
    Ok(())
}

pub async fn run(
    args: AdminCliArgs,
    ctx: AdminContext,
    chain_spec: ChainSpec,
    providers: impl Providers + 'static,
    task_spawner: impl TaskSpawnerExt + 'static,
) -> anyhow::Result<()> {
    match args.command {
        Command::ListSigners(args) => match args.signer_args.layout {
            SignerLayout::Mapping => {
                list_mapped_signers::list_mapped_signers(args, &ctx, &chain_spec, providers)
                    .await?;
            }
            SignerLayout::Legacy => {
                list_signers::list_signers(args, chain_spec, providers, task_spawner).await?;
            }
        },
        Command::FundSigners(args) => {
            ensure_legacy_layout("fund-signers", &args.signer_args)?;
            fund_signers::fund_signers(args, chain_spec, providers, task_spawner).await?;
        }
        Command::DefundSigners(args) => match args.signer_args.layout {
            SignerLayout::Mapping => {
                defund_mapped_signers::defund_mapped_signers(
                    args,
                    &ctx,
                    &chain_spec,
                    providers,
                    task_spawner,
                )
                .await?;
            }
            SignerLayout::Legacy => {
                defund_signers::defund_signers(args, chain_spec, providers, task_spawner).await?;
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use rundler_signer::mapping::FundingGroup;

    use super::*;

    const DEFUND_TO: &str = "0x0000000000000000000000000000000000000001";

    fn command(args: &[&str]) -> Command {
        AdminCliArgs::parse_from(std::iter::once("admin").chain(args.iter().copied())).command
    }

    /// The layout guard each command applies before doing anything.
    fn check_layout(command: &Command) -> anyhow::Result<()> {
        match command {
            // list-signers and defund-signers support both layouts
            Command::ListSigners(_) | Command::DefundSigners(_) => Ok(()),
            Command::FundSigners(args) => ensure_legacy_layout("fund-signers", &args.signer_args),
        }
    }

    #[test]
    fn fund_refuses_mapping_layout() {
        let err =
            check_layout(&command(&["fund-signers", "--signer.layout", "mapping"])).unwrap_err();
        assert!(err.to_string().contains("SIGNER_LAYOUT=mapping"), "{err}");
    }

    #[test]
    fn defund_allows_mapping_layout() {
        check_layout(&command(&[
            "defund-signers",
            "--signer.layout",
            "mapping",
            "--group",
            "a",
        ]))
        .unwrap();
    }

    #[test]
    fn defund_parses_mapping_selectors() {
        let Command::DefundSigners(args) = command(&[
            "defund-signers",
            "--signer.layout",
            "mapping",
            "--keys",
            "0x0000000000000000000000000000000000000001,key-id",
            "--entry-point",
            "v0.9",
            "--group",
            "a,b",
            "--unused",
            "--drain",
        ]) else {
            panic!("expected defund-signers");
        };
        assert_eq!(args.to, None);
        assert!(args.unused && args.drain);
        assert_eq!(
            args.keys,
            vec!["0x0000000000000000000000000000000000000001", "key-id"]
        );
        assert_eq!(args.entry_points, vec![EntryPointVersion::V0_9]);
        assert_eq!(args.groups, vec![FundingGroup::A, FundingGroup::B]);
        assert_eq!(
            args.mapping_only_flags(),
            vec!["--keys", "--entry-point", "--group", "--unused", "--drain"]
        );
    }

    #[test]
    fn defund_legacy_still_takes_to() {
        let Command::DefundSigners(args) = command(&["defund-signers", "--to", DEFUND_TO]) else {
            panic!("expected defund-signers");
        };
        assert_eq!(args.to, Some(DEFUND_TO.parse().unwrap()));
        assert!(args.mapping_only_flags().is_empty());
    }

    #[test]
    fn signer_commands_allow_legacy_layout() {
        for args in [
            vec!["list-signers"],
            vec!["fund-signers", "--signer.layout", "legacy"],
            vec!["defund-signers", "--to", DEFUND_TO],
        ] {
            check_layout(&command(&args)).unwrap();
        }
    }

    #[test]
    fn list_signers_parses_mapping_filters() {
        let Command::ListSigners(args) = command(&[
            "list-signers",
            "--signer.layout",
            "mapping",
            "--entry-point",
            "v0.6,v0.7",
            "--group",
            "b",
            "--selected-only",
            "--keys",
        ]) else {
            panic!("expected list-signers");
        };
        assert_eq!(args.signer_args.layout, SignerLayout::Mapping);
        assert_eq!(
            args.entry_points,
            vec![EntryPointVersion::V0_6, EntryPointVersion::V0_7]
        );
        assert_eq!(args.groups, vec![FundingGroup::B]);
        assert!(args.selected_only && args.keys);
        assert_eq!(
            args.mapping_only_flags(),
            vec!["--entry-point", "--group", "--selected-only", "--keys"]
        );
    }

    #[test]
    fn list_signers_legacy_has_no_mapping_flags() {
        let Command::ListSigners(args) = command(&["list-signers", "--count", "2"]) else {
            panic!("expected list-signers");
        };
        assert!(args.mapping_only_flags().is_empty());
    }

    #[test]
    fn list_signers_rejects_unknown_group() {
        let err =
            AdminCliArgs::try_parse_from(["admin", "list-signers", "--group", "d"]).unwrap_err();
        assert!(err.to_string().contains("unknown funding group"), "{err}");
    }
}

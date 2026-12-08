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

use std::{net::SocketAddr, str::FromStr, sync::Arc, time::Duration};

use alloy_primitives::Address;
use anyhow::Context;
use clap::Args;
use rundler_builder::{
    self, BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT, BloxrouteSenderArgs, BuilderEvent,
    BuilderEventKind, BuilderSettings, BuilderTask, BuilderTaskArgs, EntryPointBuilderSettings,
    FallbackSenderArgs, FlashbotsSenderArgs, LocalBuilderBuilder, PolygonPrivateArgs,
    RawSenderArgs, SkipReason, TransactionSenderArgs, TransactionSenderKind, WorkerLayout,
};
use rundler_pbh::PbhSubmissionProxy;
use rundler_pool::RemotePoolClient;
use rundler_provider::{AlloyNetworkConfig, Providers};
use rundler_signer::{SigningScheme, mapping::SignerMapping};
use rundler_sim::MempoolConfigs;
use rundler_task::{
    TaskSpawnerExt,
    server::{connect_with_retries_shutdown, format_socket_addr},
};
use rundler_types::{
    EntryPointVersion, TX_MAX_GAS_LIMIT,
    chain::{ChainSpec, ContractRegistry, ForkActivation},
    proxy::SubmissionProxy,
};
use rundler_utils::{
    emit::{self, EVENT_CHANNEL_CAPACITY, WithEntryPoint},
    math,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use tokio::sync::broadcast;

use super::{
    CommonArgs,
    json::get_json_config,
    proxy::{PassThroughProxy, SubmissionProxyType},
    signer::{SignerArgs, SignerLayout},
};

const REQUEST_CHANNEL_CAPACITY: usize = 1024;

/// CLI options for the builder
#[derive(Args, Debug)]
#[command(next_help_heading = "BUILDER")]
pub struct BuilderArgs {
    /// Port to listen on for gRPC requests
    #[arg(
        long = "builder.port",
        name = "builder.port",
        env = "BUILDER_PORT",
        default_value = "50051"
    )]
    pub port: u16,

    /// Host to listen on for gRPC requests
    #[arg(
        long = "builder.host",
        name = "builder.host",
        env = "BUILDER_HOST",
        default_value = "127.0.0.1"
    )]
    pub host: String,

    #[command(flatten)]
    signer_args: SignerArgs,

    /// Maximum number of ops to include in one bundle.
    #[arg(
        long = "builder.max_bundle_size",
        name = "builder.max_bundle_size",
        env = "BUILDER_MAX_BUNDLE_SIZE",
        default_value = "128"
    )]
    max_bundle_size: u64,

    /// Choice of what sender type to to use for transaction submission.
    /// Defaults to the value of `raw`. Other options include `flashbots`,
    /// `conditional` and `bloxroute`
    #[arg(
        long = "builder.sender",
        name = "builder.sender",
        env = "BUILDER_SENDER",
        value_enum,
        default_value = "raw"
    )]
    pub sender_type: TransactionSenderKind,

    /// If present, the url of the ETH provider that will be used to send
    /// transactions. Defaults to the value of `node_http`.
    ///
    /// Only used when BUILDER_SENDER is "raw" or "polygonprivate". Never used by
    /// the fallback sender, which always submits to `node_http`.
    // A secret: a relay URL can carry a key, and the parsed options are logged
    #[arg(
        long = "builder.submit_url",
        name = "builder.submit_url",
        env = "BUILDER_SUBMIT_URL",
        value_parser = super::parse_secret
    )]
    pub submit_url: Option<SecretString>,

    /// Use the conditional RPC endpoint for transaction submission.
    ///
    /// Only used when BUILDER_SENDER is "raw"
    #[arg(
        long = "builder.use_conditional_rpc",
        name = "builder.use_conditional_rpc",
        env = "BUILDER_USE_CONDITIONAL_RPC",
        default_value = "false"
    )]
    pub use_conditional_rpc: bool,

    /// A list of builders to pass into the Flashbots Relay RPC.
    ///
    /// Only used when BUILDER_SENDER is "flashbots"
    #[arg(
        long = "builder.flashbots_relay_builders",
        name = "builder.flashbots_relay_builders",
        env = "BUILDER_FLASHBOTS_RELAY_BUILDERS",
        value_delimiter = ',',
        default_value = "flashbots"
    )]
    flashbots_relay_builders: Vec<String>,

    /// A private key used to authenticate with the Flashbots relay.
    ///
    /// Only used when BUILDER_SENDER is "flashbots"
    #[arg(
        long = "builder.flashbots_relay_auth_key",
        name = "builder.flashbots_relay_auth_key",
        env = "BUILDER_FLASHBOTS_RELAY_AUTH_KEY",
        value_parser = super::parse_secret
    )]
    flashbots_relay_auth_key: Option<SecretString>,

    /// Auth header to use for Bloxroute polygon_private_tx sender
    ///
    /// Only used when BUILDER_SENDER is "bloxroute"
    #[arg(
        long = "builder.bloxroute_auth_header",
        name = "builder.bloxroute_auth_header",
        env = "BUILDER_BLOXROUTE_AUTH_HEADER",
        value_parser = super::parse_secret
    )]
    bloxroute_auth_header: Option<SecretString>,

    /// Enable automatic failover to the raw sender for non-raw sender types.
    /// Set to the number of seconds to remain on the fallback before re-attempting
    /// the primary. If unset, no fallback is configured.
    #[arg(
        long = "builder.sender_recovery_interval_secs",
        name = "builder.sender_recovery_interval_secs",
        env = "BUILDER_SENDER_RECOVERY_INTERVAL_SECS"
    )]
    sender_recovery_interval_secs: Option<u64>,

    /// Number of consecutive SenderUnavailable errors from the primary before
    /// activating the fallback. Only applies when fallback is configured.
    #[arg(
        long = "builder.sender_failure_threshold",
        name = "builder.sender_failure_threshold",
        env = "BUILDER_SENDER_FAILURE_THRESHOLD",
        default_value = "3"
    )]
    sender_failure_threshold: u32,

    /// After submitting a bundle transaction, the maximum number of blocks to
    /// wait for that transaction to mine before we try resending with higher
    /// gas fees.
    #[arg(
        long = "builder.max_blocks_to_wait_for_mine",
        name = "builder.max_blocks_to_wait_for_mine",
        env = "BUILDER_MAX_BLOCKS_TO_WAIT_FOR_MINE",
        default_value = "2"
    )]
    max_blocks_to_wait_for_mine: u64,

    /// Percentage amount to increase gas fees when retrying a transaction after
    /// it failed to mine.
    #[arg(
        long = "builder.replacement_fee_percent_increase",
        name = "builder.replacement_fee_percent_increase",
        env = "BUILDER_REPLACEMENT_FEE_PERCENT_INCREASE",
        default_value = "10"
    )]
    replacement_fee_percent_increase: u32,

    /// Maximum number of times to increase gas fees when retrying a cancellation transaction
    /// before giving up.
    #[arg(
        long = "builder.max_cancellation_fee_increases",
        name = "builder.max_cancellation_fee_increases",
        env = "BUILDER_MAX_CANCELLATION_FEE_INCREASES",
        default_value = "15"
    )]
    max_cancellation_fee_increases: u64,

    /// The maximum number of blocks to wait in a replacement underpriced state before issuing
    /// a cancellation transaction.
    #[arg(
        long = "builder.max_replacement_underpriced_blocks",
        name = "builder.max_replacement_underpriced_blocks",
        env = "BUILDER_MAX_REPLACEMENT_UNDERPRICED_BLOCKS",
        default_value = "20"
    )]
    max_replacement_underpriced_blocks: u64,

    /// The maximum number of ops requested from mempool
    #[arg(
        long = "builder.assigner_max_ops_per_request",
        name = "builder.assigner_max_ops_per_request",
        env = "BUILDER_ASSIGNER_MAX_OPS_PER_REQUEST",
        default_value = "1024"
    )]
    assigner_max_ops_per_request: u64,

    /// Starvation multiplier for the assigner (applied to `num_signers` before force-selecting a starved entrypoint).
    #[arg(
        long = "builder.assigner_starvation_ratio",
        name = "builder.assigner_starvation_ratio",
        env = "BUILDER_ASSIGNER_STARVATION_RATIO",
        default_value = "0.50"
    )]
    assigner_starvation_ratio: f64,

    /// Initial delay a builder waits before its next submission after the
    /// submission endpoint rate limited it, doubling with each consecutive
    /// rate-limited attempt. Any attempt that is not rate limited resets it.
    #[arg(
        long = "builder.rate_limit_backoff_initial_millis",
        name = "builder.rate_limit_backoff_initial_millis",
        env = "BUILDER_RATE_LIMIT_BACKOFF_INITIAL_MILLIS",
        default_value = "100"
    )]
    rate_limit_backoff_initial_millis: u64,

    /// Maximum delay a builder waits between submissions while the submission
    /// endpoint is rate limiting it.
    #[arg(
        long = "builder.rate_limit_backoff_max_millis",
        name = "builder.rate_limit_backoff_max_millis",
        env = "BUILDER_RATE_LIMIT_BACKOFF_MAX_MILLIS",
        default_value = "2000"
    )]
    rate_limit_backoff_max_millis: u64,
}

impl BuilderArgs {
    /// The signing scheme and worker layout for the configured `signer.layout`.
    async fn signing_config(
        &self,
        enabled_entry_points: &[EntryPointVersion],
        num_signers: u64,
    ) -> anyhow::Result<(SigningScheme, WorkerLayout)> {
        match self.signer_args.layout {
            SignerLayout::Legacy => Ok((
                self.signer_args
                    .signing_scheme(Some(num_signers as usize))?,
                WorkerLayout::Shared { num_signers },
            )),
            SignerLayout::Mapping => {
                let path = self
                    .signer_args
                    .mapping_path
                    .as_deref()
                    .context("SIGNER_LAYOUT=mapping requires SIGNER_MAPPING_PATH")?;
                let mapping = get_json_config::<SignerMapping>(path)
                    .await
                    .with_context(|| format!("should load signer mapping from {path}"))?;
                let scheme = self
                    .signer_args
                    .mapped_signing_scheme(mapping, enabled_entry_points)?;
                let counts = self
                    .signer_args
                    .counts
                    .clone()
                    .context("SIGNER_LAYOUT=mapping requires SIGNER_COUNTS")?;
                tracing::info!(
                    "Signer layout: mapping from {path}; NUM_SIGNERS and SIGNER_AWS_KMS_GROUPED_KEYS are ignored"
                );
                Ok((scheme, WorkerLayout::PerEntryPoint { counts }))
            }
        }
    }

    /// Convert the CLI arguments into the arguments for the builder combining
    /// common and builder specific arguments.
    pub async fn to_args(
        &self,
        chain_spec: ChainSpec,
        common: &CommonArgs,
        remote_address: Option<SocketAddr>,
        mempool_configs: Option<MempoolConfigs>,
        entry_point_builders: Option<EntryPointBuilderConfigs>,
    ) -> anyhow::Result<BuilderTaskArgs> {
        let rpc_url = common.node_http_url()?.to_string();

        let mempool_configs = mempool_configs.unwrap_or_default();
        let entry_point_builders = entry_point_builders.unwrap_or_default();
        let mut entry_points = vec![];

        for ep in &common.enabled_entry_points {
            let ep_address = chain_spec.entry_point_address(*ep);

            // Get builder configs for this entry point by address, or empty if not configured
            let builders: Vec<BuilderSettings> = entry_point_builders
                .get_for_entry_point(ep_address)
                .map(|ep_config| {
                    ep_config
                        .builders
                        .iter()
                        .map(|b| BuilderSettings {
                            filter_id: b.filter_id.clone(),
                            submission_proxy: b.proxy,
                        })
                        .collect()
                })
                .unwrap_or_else(|| {
                    // no explicit builder settings set for this entry point, use default
                    vec![BuilderSettings {
                        filter_id: None,
                        submission_proxy: None,
                    }]
                });

            entry_points.push(EntryPointBuilderSettings {
                address: ep_address,
                version: *ep,
                mempool_configs: mempool_configs.get_for_entry_point(ep_address),
                builders,
            });
        }

        let sender_args = self.sender_args(&chain_spec, &rpc_url)?;
        let (signing_scheme, worker_layout) = self
            .signing_config(&common.enabled_entry_points, common.num_signers)
            .await?;

        let da_gas_tracking_enabled =
            super::lint_da_gas_tracking(common.da_gas_tracking_enabled, &chain_spec);

        let alloy_network_config = AlloyNetworkConfig::try_from(common)?;

        let bundle_limits = common.bundle_limits(&chain_spec);
        check_single_op_state_gas_headroom(
            &chain_spec,
            bundle_limits.max_bundle_execution_gas_limit,
        )?;

        tracing::info!(
            "Builder bundle limits: Chain transaction gas limit: {}. Target bundle gas: {}. Max bundle gas: {}",
            chain_spec.transaction_gas_limit(),
            bundle_limits.target_bundle_execution_gas_limit,
            bundle_limits.max_bundle_execution_gas_limit
        );

        Ok(BuilderTaskArgs {
            entry_points,
            signing_scheme,
            worker_layout,
            auto_fund: true,
            unsafe_mode: common.unsafe_mode,
            rpc_url,
            max_bundle_size: self.max_bundle_size,
            target_bundle_gas: bundle_limits.target_bundle_execution_gas_limit,
            max_bundle_gas: bundle_limits.max_bundle_execution_gas_limit,
            sender_args,
            sim_settings: common.try_into()?,
            max_blocks_to_wait_for_mine: self.max_blocks_to_wait_for_mine,
            replacement_fee_percent_increase: self.replacement_fee_percent_increase,
            max_cancellation_fee_increases: self.max_cancellation_fee_increases,
            max_replacement_underpriced_blocks: self.max_replacement_underpriced_blocks,
            remote_address,
            da_gas_tracking_enabled,
            alloy_network_config,
            max_expected_storage_slots: common.max_expected_storage_slots.unwrap_or(usize::MAX),
            verification_gas_limit_efficiency_reject_threshold: common
                .verification_gas_limit_efficiency_reject_threshold,
            chain_spec,
            assigner_max_ops_per_request: self.assigner_max_ops_per_request,
            assigner_starvation_ratio: self.assigner_starvation_ratio,
            rate_limit_backoff_initial: Duration::from_millis(
                self.rate_limit_backoff_initial_millis,
            ),
            rate_limit_backoff_max: Duration::from_millis(self.rate_limit_backoff_max_millis),
        })
    }

    fn sender_args(
        &self,
        chain_spec: &ChainSpec,
        rpc_url: &str,
    ) -> anyhow::Result<TransactionSenderArgs> {
        // The raw sender that stands in for an unavailable primary. It submits
        // to `rpc_url` rather than `submit_url` because `submit_url` is the
        // primary's own endpoint (`polygonprivate` submits there), and a
        // fallback is only useful on an endpoint independent of the primary.
        let fallback_args = || RawSenderArgs {
            submit_url: rpc_url.into(),
            use_conditional_rpc: false,
            chain_spec: chain_spec.clone(),
        };

        // Wrap `primary` in a FallbackSenderArgs if recovery is configured.
        let maybe_with_fallback = |primary: TransactionSenderArgs| -> TransactionSenderArgs {
            if let Some(secs) = self.sender_recovery_interval_secs {
                TransactionSenderArgs::Fallback(FallbackSenderArgs {
                    primary: Box::new(primary),
                    fallback: Box::new(TransactionSenderArgs::Raw(fallback_args())),
                    recovery_interval: std::time::Duration::from_secs(secs),
                    failure_threshold: self.sender_failure_threshold,
                })
            } else {
                primary
            }
        };

        match self.sender_type {
            TransactionSenderKind::Raw => Ok(TransactionSenderArgs::Raw(RawSenderArgs {
                submit_url: self
                    .submit_url
                    .as_ref()
                    .map_or_else(|| rpc_url.into(), |url| url.expose_secret().into()),
                use_conditional_rpc: self.use_conditional_rpc,
                chain_spec: chain_spec.clone(),
            })),
            TransactionSenderKind::PolygonPrivate => {
                let primary = TransactionSenderArgs::PolygonPrivate(PolygonPrivateArgs {
                    submit_url: self
                        .submit_url
                        .as_ref()
                        .map_or_else(|| rpc_url.into(), |url| url.expose_secret().into()),
                });
                Ok(maybe_with_fallback(primary))
            }
            TransactionSenderKind::Flashbots => {
                if !chain_spec.flashbots_enabled {
                    return Err(anyhow::anyhow!("Flashbots sender is not enabled for chain"));
                }
                let primary = TransactionSenderArgs::Flashbots(FlashbotsSenderArgs {
                    builders: self.flashbots_relay_builders.clone(),
                    relay_url: chain_spec
                        .flashbots_relay_url
                        .clone()
                        .context("should have a relay URL (chain spec: flashbots_relay_url)")?,
                    auth_key: self.flashbots_relay_auth_key.clone().context(
                        "should have a flashbots relay auth key (cli: flashbots_relay_auth_key)",
                    )?,
                });
                Ok(maybe_with_fallback(primary))
            }
            TransactionSenderKind::Bloxroute => {
                if !chain_spec.bloxroute_enabled {
                    return Err(anyhow::anyhow!("Bloxroute sender is not enabled for chain"));
                }
                let primary = TransactionSenderArgs::Bloxroute(BloxrouteSenderArgs {
                    header: self
                        .bloxroute_auth_header
                        .clone()
                        .context("should have a bloxroute auth header")?,
                });
                Ok(maybe_with_fallback(primary))
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EntryPointBuilderConfigs {
    // Builder configs per entry point
    entry_points: Vec<EntryPointBuilderConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EntryPointBuilderConfig {
    // Entry point address
    pub(crate) address: Address,
    // Builder configs
    pub(crate) builders: Vec<BuilderConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BuilderConfig {
    // Filter ID to use for this builder (for pool filtering)
    pub(crate) filter_id: Option<String>,
    // Submitter proxy to use for builders
    pub(crate) proxy: Option<Address>,
    // Type of proxy to use for builders
    pub(crate) proxy_type: Option<String>,
}

impl EntryPointBuilderConfigs {
    pub(crate) fn get_for_entry_point(&self, address: Address) -> Option<&EntryPointBuilderConfig> {
        self.entry_points.iter().find(|ep| ep.address == address)
    }

    pub(crate) fn set_proxies(&self, chain_spec: &mut ChainSpec) {
        let mut registry = ContractRegistry::<Arc<dyn SubmissionProxy>>::default();

        for entry_point in &self.entry_points {
            for builder in &entry_point.builders {
                if let Some(proxy) = builder.proxy {
                    let proxy_type = if let Some(proxy_type) = &builder.proxy_type {
                        SubmissionProxyType::from_str(proxy_type)
                            .unwrap_or_else(|_| panic!("proxyType not supported: {}", proxy_type))
                    } else {
                        SubmissionProxyType::PassThrough
                    };

                    match proxy_type {
                        SubmissionProxyType::PassThrough => {
                            registry.register(proxy, Arc::new(PassThroughProxy::new(proxy)));
                        }
                        SubmissionProxyType::Pbh => {
                            registry.register(proxy, Arc::new(PbhSubmissionProxy::new(proxy)));
                        }
                    }
                }
            }
        }

        chain_spec.set_submission_proxies(Arc::new(registry));
    }
}

/// CLI options for the Builder server standalone
#[derive(Args, Debug)]
pub struct BuilderCliArgs {
    #[command(flatten)]
    builder: BuilderArgs,

    #[arg(
        long = "builder.pool_url",
        name = "builder.pool_url",
        env = "BUILDER_POOL_URL",
        default_value = "http://localhost:50051",
        global = true
    )]
    pool_url: String,
}

pub async fn spawn_tasks<T: TaskSpawnerExt + 'static>(
    task_spawner: T,
    chain_spec: ChainSpec,
    builder_args: BuilderCliArgs,
    common_args: CommonArgs,
    providers: impl Providers + 'static,
    mempool_configs: Option<MempoolConfigs>,
    entry_point_builders: Option<EntryPointBuilderConfigs>,
) -> anyhow::Result<()> {
    let BuilderCliArgs {
        builder: builder_args,
        pool_url,
    } = builder_args;

    let (event_sender, event_rx) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
    task_spawner.spawn_critical(
        "recv and log events",
        Box::pin(emit::receive_and_log_events_with_filter(
            event_rx,
            is_nonspammy_event,
        )),
    );

    let task_args = builder_args
        .to_args(
            chain_spec.clone(),
            &common_args,
            Some(format_socket_addr(&builder_args.host, builder_args.port).parse()?),
            mempool_configs,
            entry_point_builders,
        )
        .await?;

    let pool = connect_with_retries_shutdown(
        "op pool from builder",
        &pool_url,
        |url| RemotePoolClient::connect(url, chain_spec.clone(), Box::new(task_spawner.clone())),
        tokio::signal::ctrl_c(),
    )
    .await?;

    let signer_manager = rundler_signer::new_signer_manager(
        &task_args.signing_scheme,
        task_args.auto_fund,
        &chain_spec,
        providers.evm().clone(),
        providers.da_gas_oracle().clone(),
        &task_spawner,
    )
    .await?;

    let builder_builder =
        LocalBuilderBuilder::new(REQUEST_CHANNEL_CAPACITY, signer_manager.clone());

    BuilderTask::new(
        task_args,
        event_sender,
        builder_builder,
        pool,
        providers,
        signer_manager,
    )
    .spawn(task_spawner)
    .await?;

    Ok(())
}

/// Filters builder events that report a steady-state condition on every
/// bundle attempt out of the log stream. Such conditions are tracked as
/// gauges instead.
pub fn is_nonspammy_event(event: &WithEntryPoint<BuilderEvent>) -> bool {
    // An idle builder forms an empty bundle every cycle.
    if let BuilderEventKind::FormedBundle {
        tx_details,
        fee_increase_count,
        ..
    } = &event.event.kind
        && tx_details.is_none()
        && *fee_increase_count == 0
    {
        return false;
    }
    // A bundler-sponsored op whose budget no longer covers the gas price is
    // skipped on every bundle attempt until fees drop or it expires. The
    // assigner's `ep_sponsorship_budget_blocked_ops` gauge tracks the count.
    if let BuilderEventKind::SkippedOp {
        reason: SkipReason::OverSponsorshipMaxCost { .. },
        ..
    } = &event.event.kind
    {
        return false;
    }
    true
}

/// Checks, on a chain with Glamsterdam, that an op bundled alone fits its transaction.
///
/// The builder lets such an op go over `max_bundle_gas` by its state gas, since admission and gas
/// estimation cap its computation gas without it. With the builder's gas overhead, the transaction
/// must still fit the chain's transaction gas limit, and 2^24: above 2^24 it would get an EIP-8037
/// state-gas reservoir, which would pay for state that the op's limits pay for in a metered bundle.
fn check_single_op_state_gas_headroom(
    chain_spec: &ChainSpec,
    max_bundle_gas: u128,
) -> anyhow::Result<()> {
    if chain_spec.glamsterdam_activation == ForkActivation::Never {
        return Ok(());
    }
    // The most state gas an op can have, with the gas schedule before activation (the spec's own
    // fields) or after it
    let max_state_gas = rundler_types::max_state_pre_verification_gas(chain_spec).max(
        rundler_types::max_state_pre_verification_gas(&chain_spec.at_timestamp(u64::MAX)),
    );
    let tx_gas = math::increase_by_percent(
        max_bundle_gas.saturating_add(max_state_gas),
        BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT,
    );
    let tx_gas_limit = chain_spec
        .transaction_gas_limit()
        .min(u128::from(TX_MAX_GAS_LIMIT));
    if tx_gas > tx_gas_limit {
        anyhow::bail!(
            "max_bundle_execution_gas ({max_bundle_gas}) is too large on a chain with Glamsterdam: an op bundled alone may go over it by its state gas (up to {max_state_gas}), and its transaction then needs {tx_gas} gas with the {BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT}% overhead, above {tx_gas_limit}. Lower max_bundle_transaction_gas_limit_ratio, or, if the chain's transaction_gas_limit is unset or above {TX_MAX_GAS_LIMIT}, set it to {TX_MAX_GAS_LIMIT}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, U256};
    use clap::Parser;
    use rundler_types::GasFees;

    use super::*;

    const RPC_URL: &str = "https://node.example.com/v2/key";
    const SUBMIT_URL: &str = "https://priv-rpc-gateway.example.com/?key=key";

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        builder: BuilderArgs,
    }

    fn builder_args(args: &[&str]) -> BuilderArgs {
        TestCli::parse_from(std::iter::once("test").chain(args.iter().copied())).builder
    }

    #[test]
    fn single_op_state_gas_headroom_is_checked_on_glamsterdam_chains() {
        let spec = |glamsterdam_activation| ChainSpec {
            glamsterdam_activation,
            transaction_gas_limit: TX_MAX_GAS_LIMIT,
            ..Default::default()
        };
        let cap = |ratio| spec(ForkActivation::Never).transaction_gas_limit_mult(ratio);

        // Without Glamsterdam nothing is checked
        assert!(
            check_single_op_state_gas_headroom(&spec(ForkActivation::Never), cap(0.95)).is_ok()
        );
        // With Glamsterdam scheduled or active, 0.95 of 2^24 fits with the gas overhead, but not
        // with the refund write's state gas as well. The default 0.9 leaves room for it, and the
        // most is about 0.946.
        for activation in [ForkActivation::Genesis, ForkActivation::Timestamp(u64::MAX)] {
            let cs = spec(activation);
            assert!(check_single_op_state_gas_headroom(&cs, cap(0.9)).is_ok());
            assert!(check_single_op_state_gas_headroom(&cs, cap(0.9465)).is_ok());
            assert!(check_single_op_state_gas_headroom(&cs, cap(0.9466)).is_err());
            let err = check_single_op_state_gas_headroom(&cs, cap(0.95)).unwrap_err();
            assert!(
                err.to_string()
                    .starts_with("max_bundle_execution_gas (15938355) is too large"),
                "{err}"
            );

            // With a transaction gas limit above 2^24, the transaction must still fit 2^24
            let above = ChainSpec {
                transaction_gas_limit: 30_000_000,
                ..cs
            };
            let err =
                check_single_op_state_gas_headroom(&above, above.transaction_gas_limit_mult(0.9))
                    .unwrap_err();
            assert!(err.to_string().ends_with("set it to 16777216"), "{err}");
        }
    }

    const GOLDEN_MAPPING: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/signer/testdata/signer-mapping.golden.json"
    );
    const ALL_EPS: [EntryPointVersion; 4] = [
        EntryPointVersion::V0_6,
        EntryPointVersion::V0_7,
        EntryPointVersion::V0_8,
        EntryPointVersion::V0_9,
    ];

    /// Mapping-mode signer flags (an empty value is a boolean flag); `skip` drops a flag by
    /// name to test missing settings.
    fn mapping_args(counts: &str, skip: &[&str]) -> BuilderArgs {
        let flags: Vec<(&str, &str)> = vec![
            ("--signer.layout", "mapping"),
            ("--signer.mapping_path", GOLDEN_MAPPING),
            ("--signer.counts", counts),
            ("--signer.enable_kms_funding", ""),
            ("--signer.aws_kms_key_ids", "fund-a,fund-b,fund-c"),
            ("--signer.fund_below", "0.05"),
            ("--signer.fund_to", "0.1"),
        ];
        let args: Vec<&str> = flags
            .into_iter()
            .filter(|(flag, _)| !skip.contains(flag))
            .flat_map(|(flag, value)| [flag, value])
            .filter(|arg| !arg.is_empty())
            .collect();
        builder_args(&args)
    }

    #[tokio::test]
    async fn signer_layout_defaults_to_legacy() {
        let args = builder_args(&["--signer.private_keys", &format!("0x{}", "11".repeat(32))]);
        assert_eq!(args.signer_args.layout, SignerLayout::Legacy);
        let (scheme, layout) = args.signing_config(&ALL_EPS, 1).await.unwrap();
        assert!(matches!(scheme, SigningScheme::PrivateKeys { .. }));
        assert_eq!(layout, WorkerLayout::Shared { num_signers: 1 });
    }

    #[tokio::test]
    async fn mapping_layout_builds_mapped_scheme() {
        let args = mapping_args("v0.6=1,v0.7=2,v0.8=1,v0.9=1", &[]);
        let (scheme, layout) = args.signing_config(&ALL_EPS, 32).await.unwrap();
        let SigningScheme::KmsFundingMapped {
            funding_key_ids,
            counts,
            ..
        } = scheme
        else {
            panic!("expected a mapped signing scheme, got {scheme:?}");
        };
        assert_eq!(funding_key_ids, ["fund-a", "fund-b", "fund-c"]);
        assert_eq!(counts.total(), 5);
        assert_eq!(layout, WorkerLayout::PerEntryPoint { counts });
    }

    #[tokio::test]
    async fn mapping_layout_reports_missing_settings() {
        let counts = "v0.6=1,v0.7=1,v0.8=1,v0.9=1";
        for (skip, message) in [
            ("--signer.mapping_path", "requires SIGNER_MAPPING_PATH"),
            ("--signer.counts", "requires SIGNER_COUNTS"),
            (
                "--signer.enable_kms_funding",
                "requires SIGNER_ENABLE_KMS_FUNDING",
            ),
            (
                "--signer.aws_kms_key_ids",
                "requires exactly 3 funding keys",
            ),
        ] {
            let err = mapping_args(counts, &[skip])
                .signing_config(&ALL_EPS, 32)
                .await
                .unwrap_err();
            assert!(
                format!("{err:#}").contains(message),
                "missing {skip}: unexpected error {err:#}"
            );
        }
    }

    #[tokio::test]
    async fn mapping_layout_checks_counts_against_enabled_entry_points() {
        // v0.9 has a count but is not enabled.
        let err = mapping_args("v0.6=1,v0.7=1,v0.8=1,v0.9=1", &[])
            .signing_config(&ALL_EPS[..3], 32)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("v0.9, which is not enabled"),
            "{err:#}"
        );

        // The golden fixture has 2 keys per entry point and group.
        let err = mapping_args("v0.6=1,v0.7=3,v0.8=1,v0.9=1", &[])
            .signing_config(&ALL_EPS, 32)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("asks for 3 signers"), "{err:#}");
    }

    fn unwrap_fallback(sender: TransactionSenderArgs) -> FallbackSenderArgs {
        match sender {
            TransactionSenderArgs::Fallback(fallback) => fallback,
            other => panic!("expected a fallback sender, got {other:?}"),
        }
    }

    fn unwrap_raw(sender: TransactionSenderArgs) -> RawSenderArgs {
        match sender {
            TransactionSenderArgs::Raw(raw) => raw,
            other => panic!("expected a raw sender, got {other:?}"),
        }
    }

    #[test]
    fn polygon_private_fallback_submits_to_node_http() {
        let args = builder_args(&[
            "--builder.sender",
            "polygonprivate",
            "--builder.submit_url",
            SUBMIT_URL,
            "--builder.sender_recovery_interval_secs",
            "60",
        ]);

        let fallback = unwrap_fallback(args.sender_args(&ChainSpec::default(), RPC_URL).unwrap());

        // The primary keeps submitting to the private gateway...
        match *fallback.primary {
            TransactionSenderArgs::PolygonPrivate(primary) => {
                assert_eq!(primary.submit_url, SUBMIT_URL)
            }
            other => panic!("expected a polygon private primary, got {other:?}"),
        }
        // ...while the fallback reaches the public mempool through node_http.
        assert_eq!(unwrap_raw(*fallback.fallback).submit_url, RPC_URL);
    }

    #[test]
    fn flashbots_fallback_submits_to_node_http() {
        let args = builder_args(&[
            "--builder.sender",
            "flashbots",
            "--builder.submit_url",
            SUBMIT_URL,
            "--builder.sender_recovery_interval_secs",
            "60",
            "--builder.flashbots_relay_auth_key",
            "0x01",
        ]);
        let chain_spec = ChainSpec {
            flashbots_enabled: true,
            flashbots_relay_url: Some("https://relay.flashbots.net".to_owned()),
            ..Default::default()
        };

        let fallback = unwrap_fallback(args.sender_args(&chain_spec, RPC_URL).unwrap());

        assert_eq!(unwrap_raw(*fallback.fallback).submit_url, RPC_URL);
    }

    #[test]
    fn raw_sender_submits_to_submit_url() {
        let args = builder_args(&["--builder.submit_url", SUBMIT_URL]);

        let raw = unwrap_raw(args.sender_args(&ChainSpec::default(), RPC_URL).unwrap());

        assert_eq!(raw.submit_url, SUBMIT_URL);
    }

    #[test]
    fn raw_sender_defaults_to_node_http() {
        let raw = unwrap_raw(
            builder_args(&[])
                .sender_args(&ChainSpec::default(), RPC_URL)
                .unwrap(),
        );

        assert_eq!(raw.submit_url, RPC_URL);
    }

    fn builder_event(kind: BuilderEventKind) -> WithEntryPoint<BuilderEvent> {
        WithEntryPoint {
            entry_point: Address::ZERO,
            event: BuilderEvent {
                tag: "test".to_string(),
                kind,
            },
        }
    }

    fn skipped_op(reason: SkipReason) -> WithEntryPoint<BuilderEvent> {
        builder_event(BuilderEventKind::SkippedOp {
            op_hash: B256::ZERO,
            reason,
        })
    }

    #[test]
    fn nonspammy_filters_over_sponsorship_max_cost_skips() {
        let event = skipped_op(SkipReason::OverSponsorshipMaxCost {
            max_cost: U256::from(1),
            actual_cost: U256::from(2),
        });
        assert!(!is_nonspammy_event(&event));
    }

    #[test]
    fn nonspammy_keeps_other_skip_reasons() {
        let reasons = [
            SkipReason::TargetGasLimit,
            SkipReason::MaxGasLimit,
            SkipReason::InsufficientFees {
                required_fees: GasFees {
                    max_fee_per_gas: 2,
                    max_priority_fee_per_gas: 1,
                },
                actual_fees: GasFees::default(),
            },
            SkipReason::AccessedOtherSender {
                other_sender: Address::ZERO,
            },
        ];
        for reason in reasons {
            assert!(
                is_nonspammy_event(&skipped_op(reason.clone())),
                "{reason:?} should be logged"
            );
        }
    }

    #[test]
    fn nonspammy_filters_empty_formed_bundle_but_keeps_fee_bumps() {
        let empty = builder_event(BuilderEventKind::FormedBundle {
            tx_details: None,
            nonce: 0,
            fee_increase_count: 0,
            required_fees: None,
        });
        assert!(!is_nonspammy_event(&empty));

        let fee_bump = builder_event(BuilderEventKind::FormedBundle {
            tx_details: None,
            nonce: 0,
            fee_increase_count: 1,
            required_fees: None,
        });
        assert!(is_nonspammy_event(&fee_bump));
    }
}

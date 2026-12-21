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

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use futures::FutureExt;
use rundler_provider::{EntryPoint, EvmProvider, Providers, ProvidersWithEntryPointT};
use rundler_sim::{
    PrecheckerImpl, ReservoirEstimator, Simulator, SponsoredReservoirEstimator,
    simulation::{self, UnsafeSimulator},
};
use rundler_task::TaskSpawnerExt;
use rundler_types::{EntryPointAbiVersion, UserOperation, UserOperationVariant, chain::ChainSpec};
use rundler_utils::emit::WithEntryPoint;
use tokio::sync::broadcast;

use super::mempool::PoolConfig;
use crate::{
    chain::{self, Chain},
    drop_store::{DROP_STORE_WRITE_QUEUE_CAPACITY, DropRecorder},
    emit::OpPoolEvent,
    mempool::{
        AddressReputation, Mempool, PaymasterConfig, PaymasterTracker, ReputationParams, UoPool,
        UoPoolProviders,
    },
    server::{self, LocalPoolBuilder},
};

/// Arguments for the pool task.
#[derive(Debug)]
pub struct Args {
    /// Chain specification.
    pub chain_spec: ChainSpec,
    /// True if using unsafe mode.
    pub unsafe_mode: bool,
    /// HTTP URL for the full node.
    pub http_url: String,
    /// Interval to poll the chain for updates.
    pub chain_poll_interval: Duration,
    /// Number of times to retry a block sync at the `chain_poll_interval` before abandoning
    pub chain_max_sync_retries: u64,
    /// Pool configurations.
    pub pool_configs: Vec<PoolConfig>,
    /// Address to bind the remote mempool server to, if any.
    /// If not provided, a server will not be started.
    pub remote_address: Option<SocketAddr>,
    /// Channel capacity for the chain update channel.
    pub chain_update_channel_capacity: usize,
}

/// Mempool task.
pub struct PoolTask<P> {
    args: Args,
    event_sender: broadcast::Sender<WithEntryPoint<OpPoolEvent>>,
    pool_builder: LocalPoolBuilder,
    providers: P,
}

impl<P> PoolTask<P> {
    /// Create a new pool task.
    pub fn new(
        args: Args,
        event_sender: broadcast::Sender<WithEntryPoint<OpPoolEvent>>,
        pool_builder: LocalPoolBuilder,
        providers: P,
    ) -> Self {
        Self {
            args,
            event_sender,
            pool_builder,
            providers,
        }
    }
}

impl<P> PoolTask<P>
where
    P: Providers + 'static,
{
    /// Spawns the mempool task on the given task spawner.
    pub async fn spawn<T>(self, task_spawner: T) -> anyhow::Result<()>
    where
        T: TaskSpawnerExt,
    {
        let chain_id = self.args.chain_spec.id;
        tracing::info!("Chain id: {chain_id}");

        // create chain
        let chain_settings = chain::Settings {
            history_size: self.args.chain_spec.chain_history_size,
            poll_interval: self.args.chain_poll_interval,
            max_sync_retries: self.args.chain_max_sync_retries,
            channel_capacity: self.args.chain_update_channel_capacity,
            entry_point_addresses: self
                .args
                .pool_configs
                .iter()
                .map(|config| (config.entry_point, config.entry_point_version))
                .collect(),
            flashblocks: self.args.chain_spec.flashblocks_enabled,
        };

        let chain = Chain::new(self.providers.evm().clone(), chain_settings);
        let chain_subscriber = chain.subscriber();

        task_spawner.spawn_critical_with_graceful_shutdown_signal("chain watcher", |shutdown| {
            chain.watch(shutdown)
        });

        // create mempools
        let mut mempools = HashMap::new();
        for pool_config in &self.args.pool_configs {
            match pool_config.entry_point_version.abi_version() {
                EntryPointAbiVersion::V0_6 => {
                    let pool = self
                        .create_mempool_v0_6(
                            &task_spawner,
                            self.args.chain_spec.clone(),
                            pool_config,
                            self.args.unsafe_mode,
                            self.event_sender.clone(),
                        )
                        .context("should have created mempool")?;

                    mempools.insert(pool_config.entry_point, pool);
                }
                EntryPointAbiVersion::V0_7 => {
                    let pool = self
                        .create_mempool_v0_7(
                            &task_spawner,
                            self.args.chain_spec.clone(),
                            pool_config,
                            self.args.unsafe_mode,
                            self.event_sender.clone(),
                        )
                        .context("should have created mempool")?;

                    mempools.insert(pool_config.entry_point, pool);
                }
            }
        }

        if let Some(reader) = self.pool_builder.drop_store_reader() {
            let head = self
                .providers
                .evm()
                .get_block_number()
                .await
                .inspect_err(|error| {
                    tracing::warn!("drop recorder could not read the head at startup: {error:?}")
                })
                .ok();
            let recorder = DropRecorder::new(
                reader.store().clone(),
                reader.not_before().clone(),
                DROP_STORE_WRITE_QUEUE_CAPACITY,
                head,
            );
            let events = self.event_sender.subscribe();
            let chain_updates = chain_subscriber.subscribe();
            task_spawner.spawn(Box::pin(recorder.run(events, chain_updates)));
        }

        let pool_handle = self.pool_builder.get_handle();

        let ts_box = Box::new(task_spawner.clone());
        task_spawner.spawn_critical_with_graceful_shutdown_signal(
            "local pool server",
            |shutdown| {
                self.pool_builder
                    .run(ts_box, mempools, chain_subscriber, shutdown)
            },
        );

        if let Some(addr) = self.args.remote_address {
            let ts_box = Box::new(task_spawner.clone());
            task_spawner.spawn_critical_with_graceful_shutdown_signal(
                "remote mempool server",
                |shutdown| {
                    server::remote_mempool_server_task(
                        ts_box,
                        self.args.chain_spec.clone(),
                        pool_handle,
                        addr,
                        shutdown,
                    )
                },
            );
        };

        tracing::info!("Started op_pool");

        Ok(())
    }

    fn create_mempool_v0_6<T>(
        &self,
        task_spawner: &T,
        chain_spec: ChainSpec,
        pool_config: &PoolConfig,
        unsafe_mode: bool,
        event_sender: broadcast::Sender<WithEntryPoint<OpPoolEvent>>,
    ) -> anyhow::Result<Arc<dyn Mempool + 'static>>
    where
        T: TaskSpawnerExt,
    {
        let ep_providers = self
            .providers
            .ep_v0_6_providers()
            .clone()
            .context("entry point v0.6 not supplied")?;

        let sponsored_reservoir = pool_config.reservoir_estimation_settings.map(|settings| {
            Arc::new(ReservoirEstimator::new(
                self.providers.evm().clone(),
                ep_providers.entry_point().clone(),
                settings,
            )) as Arc<dyn SponsoredReservoirEstimator<_>>
        });

        if unsafe_mode {
            let simulator = UnsafeSimulator::new(
                ep_providers.entry_point().clone(),
                pool_config.sim_settings.clone(),
                &pool_config.mempool_channel_configs,
            );
            self.create_mempool(
                task_spawner,
                chain_spec,
                pool_config,
                event_sender,
                ep_providers,
                simulator,
                sponsored_reservoir,
            )
        } else {
            let simulator = simulation::new_v0_6_simulator(
                ep_providers.evm().clone(),
                ep_providers.entry_point().clone(),
                pool_config.sim_settings.clone(),
                pool_config.mempool_channel_configs.clone(),
            );
            self.create_mempool(
                task_spawner,
                chain_spec,
                pool_config,
                event_sender,
                ep_providers,
                simulator,
                sponsored_reservoir,
            )
        }
    }

    fn create_mempool_v0_7<T>(
        &self,
        task_spawner: &T,
        chain_spec: ChainSpec,
        pool_config: &PoolConfig,
        unsafe_mode: bool,
        event_sender: broadcast::Sender<WithEntryPoint<OpPoolEvent>>,
    ) -> anyhow::Result<Arc<dyn Mempool + 'static>>
    where
        T: TaskSpawnerExt,
    {
        let ep_providers = self
            .providers
            .ep_v0_7_providers(pool_config.entry_point_version)
            .clone()
            .context(format!(
                "entry point v0.7 not supplied for entry point version: {:?}",
                pool_config.entry_point_version
            ))?;

        let sponsored_reservoir = pool_config.reservoir_estimation_settings.map(|settings| {
            Arc::new(ReservoirEstimator::new(
                self.providers.evm().clone(),
                ep_providers.entry_point().clone(),
                settings,
            )) as Arc<dyn SponsoredReservoirEstimator<_>>
        });

        if unsafe_mode {
            let simulator = UnsafeSimulator::new(
                ep_providers.entry_point().clone(),
                pool_config.sim_settings.clone(),
                &pool_config.mempool_channel_configs,
            );
            self.create_mempool(
                task_spawner,
                chain_spec,
                pool_config,
                event_sender,
                ep_providers,
                simulator,
                sponsored_reservoir,
            )
        } else {
            let simulator = simulation::new_v0_7_simulator(
                self.providers.evm().clone(),
                ep_providers.entry_point().clone(),
                pool_config.sim_settings.clone(),
                pool_config.mempool_channel_configs.clone(),
            );
            self.create_mempool(
                task_spawner,
                chain_spec,
                pool_config,
                event_sender,
                ep_providers,
                simulator,
                sponsored_reservoir,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_mempool<T, UO, EP, S>(
        &self,
        task_spawner: &T,
        chain_spec: ChainSpec,
        pool_config: &PoolConfig,
        event_sender: broadcast::Sender<WithEntryPoint<OpPoolEvent>>,
        ep_providers: EP,
        simulator: S,
        sponsored_reservoir: Option<Arc<dyn SponsoredReservoirEstimator<UO>>>,
    ) -> anyhow::Result<Arc<dyn Mempool + 'static>>
    where
        T: TaskSpawnerExt,
        UO: UserOperation + From<UserOperationVariant> + Into<UserOperationVariant>,
        UserOperationVariant: From<UO>,
        EP: ProvidersWithEntryPointT<UO = UO> + 'static,
        S: Simulator<UO = UO> + 'static,
    {
        let mut prechecker = PrecheckerImpl::new(
            chain_spec,
            ep_providers.evm().clone(),
            ep_providers.entry_point().clone(),
            ep_providers.fee_estimator().clone(),
            pool_config.precheck_settings,
        );
        if let Some(sponsored_reservoir) = sponsored_reservoir {
            prechecker = prechecker.with_sponsored_reservoir(sponsored_reservoir);
        }

        let reputation = Arc::new(AddressReputation::new(
            ReputationParams::new(pool_config.reputation_tracking_enabled),
            pool_config.blocklist.clone().unwrap_or_default(),
            pool_config.allowlist.clone().unwrap_or_default(),
        ));

        // Start reputation manager
        let reputation_runner = Arc::clone(&reputation);
        task_spawner.spawn_critical(
            "reputation manager",
            async move { reputation_runner.run().await }.boxed(),
        );

        let paymaster = PaymasterTracker::new(
            ep_providers.entry_point().clone(),
            PaymasterConfig::new(
                pool_config.sim_settings.min_stake_value,
                pool_config.sim_settings.min_unstake_delay,
                pool_config.paymaster_tracking_enabled,
                pool_config.paymaster_cache_length,
            ),
        );

        // There should only be one mempool config per entry point
        let mempool_config = pool_config
            .mempool_channel_configs
            .values()
            .find(|c| c.entry_point() == *ep_providers.entry_point().address())
            .cloned()
            .unwrap_or_default();

        let uo_pool = UoPool::new(
            pool_config.clone(),
            ep_providers,
            UoPoolProviders::new(simulator, prechecker),
            event_sender,
            paymaster,
            reputation,
            mempool_config,
        );

        Ok(Arc::new(uo_pool))
    }
}

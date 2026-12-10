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

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{Address, B256, hex};
use anyhow::{Context, bail};
use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use rand::Rng;
use rundler_provider::FeeEstimator;
use rundler_signer::mapping::entry_point_name;
use rundler_task::TaskSpawner;
use rundler_types::{
    EntryPointVersion, UserOperation,
    builder::BundlingMode,
    chain::ChainSpec,
    pool::{AddressUpdate, BundleOutcome, NewHead, OpToRemove, Pool},
};
use rundler_utils::{emit::WithEntryPoint, eth};
use tokio::{
    join,
    sync::{
        broadcast, mpsc,
        mpsc::{UnboundedReceiver, UnboundedSender},
        oneshot,
    },
    time::Instant,
};
use tracing::{debug, error, info, warn};

use crate::{
    ProposerKey,
    assigner::{Assigner, AssignmentResult},
    bundle_metrics,
    bundle_proposer::{BundleData, BundleProposalRequest, BundleProposerError, BundleProposerT},
    emit::{BuilderEvent, BundleTxDetails},
    sender::{ProviderEventSignal, RpcOutcomeClass, TxSenderError},
    transaction_tracker::{
        TrackerState, TrackerUpdate, TransactionTracker, TransactionTrackerError,
    },
};

const SLEEP_JITTER_MAX_MILLIS: u64 = 9;

#[async_trait]
pub(crate) trait BundleSender: Send + Sync {
    async fn send_bundles_in_loop<T: TaskSpawner>(self, task_spawner: T);
}

#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) max_replacement_underpriced_blocks: u64,
    pub(crate) max_cancellation_fee_increases: u64,
    pub(crate) max_blocks_to_wait_for_mine: u64,
    pub(crate) rate_limit_backoff_initial: Duration,
    pub(crate) rate_limit_backoff_max: Duration,
}

pub(crate) struct BundleSenderImpl<T, C> {
    builder_tag: String,
    bundle_action_receiver: Option<mpsc::Receiver<BundleSenderAction>>,
    chain_spec: ChainSpec,
    /// The EOA address for the current work cycle. Starts as zero and is updated
    /// to the leased signer's address after each successful `begin_cycle()`.
    sender_eoa: Address,
    /// Receiver end of the shared broadcast channel that delivers new-head events
    /// to all bundle senders from a single pool subscription.
    heads_rx: broadcast::Receiver<Arc<NewHead>>,
    transaction_tracker: Option<T>,
    fee_estimator: Box<dyn FeeEstimator>,
    assigner: Arc<Assigner>,
    /// Proposers keyed by (entrypoint address, filter_id) for shared signer support
    proposers: Arc<HashMap<ProposerKey, Box<dyn BundleProposerT>>>,
    pool: C,
    settings: Settings,
    event_sender: broadcast::Sender<WithEntryPoint<BuilderEvent>>,
    /// Provider-health signal for the submission route, shared with the other
    /// builders on the route. Final submission outcomes are recorded here and
    /// its state gates poison user operation evidence in the pool.
    provider_event_signal: Arc<ProviderEventSignal>,
    /// Backoff against a submission endpoint that is rate limiting this builder.
    /// Outlives the bundle state machine: it is a property of the endpoint, not
    /// of any one bundle attempt, so state resets must not clear it.
    rate_limit_backoff: RateLimitBackoff,
    /// The only entry point this builder may send bundles to (mapping layout), or `None`
    /// if it may send to any entry point (legacy layout).
    entry_point: Option<EntryPointVersion>,
}

pub enum BundleSenderAction {
    SendBundle(SendBundleRequest),
    ChangeMode(BundlingMode),
}

pub struct SendBundleRequest {
    pub responder: oneshot::Sender<SendBundleResult>,
}

/// Response to a `SendBundleRequest` after
/// going through a full cycle of bundling, sending,
/// and waiting for the transaction to be mined.
#[derive(Debug)]
pub enum SendBundleResult {
    Success {
        block_number: u64,
        attempt_number: u64,
        tx_hash: B256,
    },
    NoOperationsInitially,
    Error(anyhow::Error),
}

// Internal result of attempting to send a bundle.
#[derive(Debug)]
enum SendBundleAttemptResult {
    // The bundle was successfully sent with the given (sender, op_hash) pairs
    Success(Arc<Vec<(Address, B256)>>),
    // There are no operations available to bundle
    NoOperationsInitially,
    // There were no operations after the fee was increased
    NoOperationsAfterFeeFilter,
    // There were no operations after the bundle was simulated
    NoOperationsAfterSimulation,
    // Underpriced
    Underpriced,
    // The node rejected the bundle validation call because its fee caps were below
    // the base fee. Nothing was submitted.
    SimulationUnderpriced,
    // Replacement Underpriced
    ReplacementUnderpriced,
    // Condition not met
    ConditionNotMet,
    // Rejected
    Rejected,
    // Insufficient Funds
    InsufficientFunds,
    // Nonce too low
    NonceTooLow,
    // The submission endpoint is rate limiting us
    RateLimited,
    // The triggering block has no timestamp, so its gas schedule is unknown. Nothing was built.
    NoBlockTimestamp,
}

impl SendBundleAttemptResult {
    /// True when the submission endpoint judged the transaction, meaning it took
    /// the request rather than refusing or never receiving it. Ends a rate-limit
    /// backoff.
    fn endpoint_judged_transaction(&self) -> bool {
        match self {
            Self::Success(_)
            | Self::Underpriced
            | Self::ReplacementUnderpriced
            | Self::ConditionNotMet
            | Self::Rejected
            | Self::InsufficientFunds
            | Self::NonceTooLow => true,
            // Rejected while building, so the submission endpoint never saw a request.
            Self::SimulationUnderpriced
            | Self::RateLimited
            | Self::NoBlockTimestamp
            | Self::NoOperationsInitially
            | Self::NoOperationsAfterFeeFilter
            | Self::NoOperationsAfterSimulation => false,
        }
    }
}

/// Per-builder backoff against a submission endpoint that is rate limiting us.
///
/// Consecutive rate-limited attempts double the wait; any attempt that is not
/// rate limited clears it.
#[derive(Debug, Default)]
struct RateLimitBackoff {
    /// Consecutive rate-limited submission attempts, which sets the delay.
    consecutive: u32,
    /// When the next submission attempt may be made, if a wait is outstanding.
    retry_after: Option<Instant>,
}

impl RateLimitBackoff {
    /// Records a rate-limited attempt and schedules the next one. Returns the
    /// delay, for logging.
    fn record(&mut self, initial: Duration, max: Duration) -> Duration {
        let delay = initial
            .saturating_mul(2u32.saturating_pow(self.consecutive))
            .min(max)
            // Builders on a route hit the limit together, so an unjittered
            // schedule would have them all retry in the same instant.
            .mul_f64(rand::thread_rng().gen_range(0.8..=1.2))
            .min(max);
        self.consecutive = self.consecutive.saturating_add(1);
        self.retry_after = Some(Instant::now() + delay);
        delay
    }

    /// Clears the backoff after an attempt that was not rate limited.
    fn clear(&mut self) {
        *self = Self::default();
    }

    /// Waits out an outstanding backoff, if any.
    async fn wait(&mut self) {
        if let Some(retry_after) = self.retry_after.take() {
            tokio::time::sleep_until(retry_after).await;
        }
    }
}

#[async_trait]
impl<T, C> BundleSender for BundleSenderImpl<T, C>
where
    T: TransactionTracker,
    C: Pool,
{
    /// Loops forever, attempting to form and send a bundle on each new block,
    /// then waiting for one bundle to be mined or dropped before forming the
    /// next one.
    async fn send_bundles_in_loop<TS: TaskSpawner>(mut self, task_spawner: TS) {
        // trigger for sending bundles
        let sender_trigger = BundleSenderTrigger::new(
            &task_spawner,
            self.bundle_action_receiver.take().unwrap(),
            Duration::from_millis(self.chain_spec.bundle_max_send_interval_millis),
            self.heads_rx.resubscribe(),
        )
        .await
        .expect("Failed to create bundle sender trigger");

        // initial state
        let mut state =
            SenderMachineState::new(sender_trigger, self.transaction_tracker.take().unwrap());

        loop {
            // Release the signer before blocking if we are idle: no pending transactions
            // and waiting for the next block trigger. The signing key is not needed
            // during the wait, so it is returned to the pool where it can be borrowed
            // for other work such as sponsored undelegation.
            if state.is_signer_releasable() {
                state.transaction_tracker.end_cycle();
            }

            // Wait out any backoff owed to the submission endpoint. Held outside the
            // state machine so it survives state resets.
            self.rate_limit_backoff.wait().await;

            // Block until the next trigger or block event arrives.
            // The signer may be free (released above) during this entire wait.
            let tracker_update = match state.wait_for_trigger().await {
                Ok(u) => u,
                Err(e) => {
                    error!("Error waiting for trigger in bundle sender loop: {e:#?}");
                    let pinned = self.assigner.pinned_proposer(self.sender_eoa);
                    self.increment_counter("builder_state_machine_errors", &pinned, 1);
                    self.assigner.release_all(self.sender_eoa);
                    state.reset();
                    continue;
                }
            };

            // Re-acquire the signer now that there is work to do. This is a no-op
            // when the signer was kept (pending transactions existed). If all signers
            // are temporarily borrowed (e.g. for undelegation), we wait here.
            while let Err(e) = state.transaction_tracker.begin_cycle().await {
                warn!("No signer available for bundle sender, retrying: {e}",);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            // Update sender_eoa to match the signer leased for this cycle. On the first
            // cycle this moves from Address::ZERO to the actual signer address; on subsequent
            // cycles it stays the same unless the signer manager assigned a different key
            // (e.g. because the prior address hit NeedsFunding).
            self.sender_eoa = state.transaction_tracker.address();

            // Execute state machine work for this trigger (build, send, cancel, etc.).
            if let Err(e) = self.step_after_trigger(&mut state, tracker_update).await {
                error!("Error in bundle sender loop: {e:#?}");
                let pinned = self.assigner.pinned_proposer(self.sender_eoa);
                self.increment_counter("builder_state_machine_errors", &pinned, 1);
                // release all operations, this may orphan an outstanding transaction and
                // cause an onchain collision. Errors should be rare.
                self.assigner.release_all(self.sender_eoa);
                state.reset();
            }
        }
    }
}

impl<T, C> BundleSenderImpl<T, C>
where
    T: TransactionTracker,
    C: Pool,
{
    async fn sleep_jitter(&self) {
        let jitter_ms = rand::thread_rng().gen_range(0..=SLEEP_JITTER_MAX_MILLIS);
        if jitter_ms > 0 {
            tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        builder_tag: String,
        bundle_action_receiver: mpsc::Receiver<BundleSenderAction>,
        chain_spec: ChainSpec,
        heads_rx: broadcast::Receiver<Arc<NewHead>>,
        transaction_tracker: T,
        fee_estimator: Box<dyn FeeEstimator>,
        assigner: Arc<Assigner>,
        proposers: Arc<HashMap<ProposerKey, Box<dyn BundleProposerT>>>,
        pool: C,
        settings: Settings,
        event_sender: broadcast::Sender<WithEntryPoint<BuilderEvent>>,
        provider_event_signal: Arc<ProviderEventSignal>,
        entry_point: Option<EntryPointVersion>,
    ) -> Self {
        Self {
            builder_tag,
            bundle_action_receiver: Some(bundle_action_receiver),
            chain_spec,
            sender_eoa: Address::ZERO,
            heads_rx,
            transaction_tracker: Some(transaction_tracker),
            fee_estimator,
            assigner,
            proposers,
            pool,
            settings,
            event_sender,
            provider_event_signal,
            rate_limit_backoff: RateLimitBackoff::default(),
            entry_point,
        }
    }

    fn increment_counter(
        &self,
        name: &'static str,
        pinned_proposer: &Option<ProposerKey>,
        value: u64,
    ) {
        let ep = pinned_proposer
            .as_ref()
            .map(|(addr, _)| addr.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        metrics::counter!(name, "sender" => self.sender_eoa.to_string(), "entry_point" => ep)
            .increment(value);
    }

    fn increment_counter_ep(&self, name: &'static str, entry_point: Address, value: u64) {
        metrics::counter!(name, "sender" => self.sender_eoa.to_string(), "entry_point" => entry_point.to_string())
            .increment(value);
    }

    fn record_histogram_ep(&self, name: &'static str, entry_point: Address, value: f64) {
        metrics::histogram!(name, "sender" => self.sender_eoa.to_string(), "entry_point" => entry_point.to_string())
            .record(value);
    }

    /// Handle the state machine work that follows a trigger. Separated so that
    /// `send_bundles_in_loop` can release the signer during the blocking wait
    /// and re-acquire it here before any signing is required.
    async fn step_after_trigger<TRIG: Trigger>(
        &mut self,
        state: &mut SenderMachineState<T, TRIG>,
        tracker_update: Option<TrackerUpdate>,
    ) -> anyhow::Result<()> {
        let has_tracker_update = tracker_update.is_some();

        match state.inner {
            InnerState::Building(building_state) => {
                // Only release locks when no transaction is in-flight. A Building state can be
                // (re-)entered while a previously sent bundle is still pending (e.g. the
                // underpriced / replacement / condition-not-met retry paths in
                // `handle_building_state`). Releasing a sender whose userOp is still in-flight —
                // submitted but not yet mined, and therefore still served by the shared pool —
                // lets another builder re-assign and re-submit the same op, producing a duplicate
                // on-chain submission where one tx reverts with AA25 invalid account nonce. This
                // mirrors the `num_pending_transactions() == 0` guard used by every per-result
                // handler in `handle_building_state`.
                if has_tracker_update && state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                self.handle_building_state(state, building_state).await?;
            }
            InnerState::Pending(pending_state) => {
                self.handle_pending_state(state, pending_state, tracker_update)
                    .await?;
                if has_tracker_update {
                    // Defer lock release until after pending handling so reverted bundles
                    // are cleaned from the pool before senders become assignable again.
                    self.assigner.release_all(self.sender_eoa);
                }
            }
            InnerState::Cancelling(cancelling_state) => {
                if has_tracker_update {
                    self.assigner.release_all(self.sender_eoa);
                }
                self.handle_cancelling_state(state, cancelling_state)
                    .await?;
            }
            InnerState::CancelPending(cancel_pending_state) => {
                self.handle_cancel_pending_state(state, cancel_pending_state, tracker_update)
                    .await?;
                if has_tracker_update {
                    self.assigner.release_all(self.sender_eoa);
                }
            }
        }

        Ok(())
    }

    async fn handle_building_state<TRIG: Trigger>(
        &mut self,
        state: &mut SenderMachineState<T, TRIG>,
        inner: BuildingState,
    ) -> anyhow::Result<()> {
        // Add a small jitter only on triggered attempts to reduce synchronized contention.
        if inner.wait_for_trigger {
            self.sleep_jitter().await;
        }

        // send bundle
        let block_number = state.block_number();
        debug!("Building bundle on block {block_number}");
        let result = self.send_bundle(state, inner.fee_increase_count).await;

        // The escalating wait starts over once the endpoint takes a request from
        // us again. Triggers that never reached the endpoint - no operations to
        // bundle, a proposal error - are not that evidence and leave the backoff
        // alone, so an idle pool between rate-limited attempts cannot silently
        // hold the wait at its initial value.
        if result
            .as_ref()
            .is_ok_and(SendBundleAttemptResult::endpoint_judged_transaction)
        {
            self.rate_limit_backoff.clear();
        }

        // Snapshot pinned proposer after send_bundle (pin is set during assignment)
        let pinned = self.assigner.pinned_proposer(self.sender_eoa);

        match result {
            Ok(SendBundleAttemptResult::Success(_)) => {
                // Senders confirmed in send_bundle, no lock release needed
                info!("Bundle sent successfully");
                state.update(InnerState::Pending(inner.to_pending(
                    block_number + self.settings.max_blocks_to_wait_for_mine,
                )));
            }
            Ok(SendBundleAttemptResult::NoOperationsInitially)
            | Ok(SendBundleAttemptResult::NoOperationsAfterSimulation) => {
                // Release all locks — cycle ending
                self.assigner.release_all(self.sender_eoa);
                debug!("No operations available");
                if inner.fee_increase_count > 0 {
                    state.transaction_tracker.abandon();
                }
                state.no_operations();
            }
            Ok(SendBundleAttemptResult::NoOperationsAfterFeeFilter) => {
                // Release locks only when nothing is pending (continuing)
                if state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                debug!("No operations to bundle after fee filtering");
                if let Some(underpriced_info) = inner.underpriced_info {
                    // If we are here, there are UOs in the pool that may be correctly priced, but are being blocked by an underpriced replacement
                    // after a fee increase. If we repeatedly get into this state, initiate a cancellation.
                    if block_number.saturating_sub(underpriced_info.since_block)
                        >= self.settings.max_replacement_underpriced_blocks
                    {
                        warn!(
                            "No operations available, but last replacement underpriced, moving to cancelling state. Round: {}. Since block {}. Current block {}. Max underpriced blocks: {}",
                            underpriced_info.rounds,
                            underpriced_info.since_block,
                            block_number,
                            self.settings.max_replacement_underpriced_blocks
                        );
                        state.update(InnerState::Cancelling(inner.to_cancelling()));
                    } else {
                        info!(
                            "No operations available, but last replacement underpriced, starting over and waiting for next trigger. Round: {}. Since block {}. Current block {}",
                            underpriced_info.rounds, underpriced_info.since_block, block_number
                        );
                        // Abandon the transaction tracker when we start the next bundle attempt fresh, may cause a `ReplacementUnderpriced` in next round
                        state.transaction_tracker.abandon();
                        state.update(InnerState::Building(inner.underpriced_round()));
                    }
                } else if inner.fee_increase_count > 0 {
                    warn!(
                        "Abandoning bundle after {} fee increases, no operations available after fee increase",
                        inner.fee_increase_count
                    );
                    self.increment_counter("builder_bundle_txns_abandoned", &pinned, 1);

                    // abandon the bundle by starting a new bundle process
                    // If the node we are using still has the transaction in the mempool, its
                    // possible we will get a `ReplacementUnderpriced` on the next iteration
                    // and will start a cancellation.
                    state.transaction_tracker.abandon();
                    state.initial();
                } else {
                    debug!("No operations available, waiting for next trigger");
                    state.no_operations();
                }
            }
            Ok(SendBundleAttemptResult::NonceTooLow) => {
                // Release all locks — cycle ending
                self.assigner.release_all(self.sender_eoa);
                info!("Nonce too low, starting new bundle attempt");
                state.reset();
            }
            Ok(SendBundleAttemptResult::Underpriced) => {
                // Release locks only when nothing is pending (continuing)
                if state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                let fee_increases = inner.fee_increase_count;
                info!(
                    "Bundle underpriced, marking as underpriced. Num fee increases {fee_increases}"
                );
                state.update(InnerState::Building(inner.underpriced(block_number)));
            }
            Ok(SendBundleAttemptResult::SimulationUnderpriced) => {
                // Release locks only when nothing is pending (continuing)
                if state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                warn!(
                    "Bundle validation call rejected as underpriced, rebuilding at re-read fees on the next trigger"
                );
                state.simulation_underpriced();
            }
            Ok(SendBundleAttemptResult::NoBlockTimestamp) => {
                // Release locks only when nothing is pending (continuing)
                if state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                warn!(
                    "No timestamp for block {}, can't select its gas schedule, skipping until the next trigger",
                    state.block_hash()
                );
                state.retry_on_next_trigger(anyhow::anyhow!(
                    "no timestamp for block {}, can't select its gas schedule",
                    state.block_hash()
                ));
            }
            Ok(SendBundleAttemptResult::ReplacementUnderpriced) => {
                // Release locks only when nothing is pending (continuing)
                if state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                let fee_increases = inner.fee_increase_count;
                info!(
                    "Replacement transaction underpriced, marking as underpriced. Num fee increases {fee_increases}"
                );
                // unabandon to allow fee estimation to consider any submitted transactions, wait for next trigger
                state.transaction_tracker.unabandon();
                state.update(InnerState::Building(inner.underpriced(block_number)));
            }
            Ok(SendBundleAttemptResult::ConditionNotMet) => {
                // Release locks only when nothing is pending (continuing)
                if state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                info!("Condition not met, will re-check conditions on next bundle attempt");
                // Set flag to pass to proposer on next make_bundle call
                state.condition_not_met = true;
                state.update(InnerState::Building(inner.retry()));
            }
            Ok(SendBundleAttemptResult::RateLimited) => {
                // Release locks only when nothing is pending (continuing)
                if state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                let delay = self.rate_limit_backoff.record(
                    self.settings.rate_limit_backoff_initial,
                    self.settings.rate_limit_backoff_max,
                );
                warn!(
                    "Submission endpoint rate limited, backing off {}ms before the next attempt",
                    delay.as_millis()
                );
                self.increment_counter("builder_bundle_txns_rate_limited", &pinned, 1);
                // The backoff is the wait, so don't also wait for the next trigger.
                state.update(InnerState::Building(inner.retry()));
            }
            Ok(SendBundleAttemptResult::InsufficientFunds) => {
                // Release all locks — cycle ending
                self.assigner.release_all(self.sender_eoa);
                info!(
                    "Insufficient funds sending bundle, resetting state and starting new bundle attempt"
                );
                state.reset();
            }
            Ok(SendBundleAttemptResult::Rejected) => {
                // Release locks only when nothing is pending (continuing)
                if state.transaction_tracker.num_pending_transactions() == 0 {
                    self.assigner.release_all(self.sender_eoa);
                }
                // Bundle was rejected, try with a higher price
                // May want to consider a simple retry instead of increasing fees, but this should be rare
                let fee_increases = inner.fee_increase_count;
                info!("Bundle rejected, assuming underpriced. Num fee increases {fee_increases}");
                state.update(InnerState::Building(inner.underpriced(block_number)));
            }
            Err(error) => {
                // Release all locks — cycle ending
                self.assigner.release_all(self.sender_eoa);
                error!("Bundle send error {error:?}");
                self.increment_counter("builder_bundle_txns_failed", &pinned, 1);
                state.bundle_error(error);
                state.transaction_tracker.reset().await;
            }
        }

        Ok(())
    }

    async fn handle_pending_state<TRIG: Trigger>(
        &mut self,
        state: &mut SenderMachineState<T, TRIG>,
        inner: PendingState,
        tracker_update: Option<TrackerUpdate>,
    ) -> anyhow::Result<()> {
        let pinned = self.assigner.pinned_proposer(self.sender_eoa);

        if let Some(update) = tracker_update {
            match update {
                TrackerUpdate::Mined {
                    block_number,
                    attempt_number,
                    gas_limit,
                    gas_used,
                    gas_price,
                    tx_hash,
                    nonce,
                    is_success,
                    user_op_events,
                    ..
                } => {
                    info!(
                        "Bundle transaction mined: block number {block_number}, attempt number {attempt_number}, gas limit {gas_limit:?}, gas used {gas_used:?}, tx hash {tx_hash}, nonce {nonce}, success {is_success}"
                    );

                    if is_success {
                        self.increment_counter("builder_bundle_txns_success", &pinned, 1);
                    } else {
                        self.increment_counter("builder_bundle_txns_reverted", &pinned, 1);
                    }
                    if let Some(limit) = gas_limit {
                        self.increment_counter("builder_bundle_gas_limit", &pinned, limit);
                    }
                    if let Some(used) = gas_used {
                        self.increment_counter("builder_bundle_gas_used", &pinned, used);
                    }
                    if let Some((entry_point, _)) = &pinned {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        bundle_metrics::record_mined_bundle(
                            *entry_point,
                            !self.chain_spec.da_pre_verification_gas
                                || self.chain_spec.include_da_gas_in_gas_limit,
                            self.chain_spec.reservoir_mode_enabled_at(now),
                            is_success,
                            gas_limit,
                            gas_used,
                            gas_price,
                            &user_op_events,
                        );
                    }

                    if !is_success && let Err(e) = self.process_revert(tx_hash, &pinned).await {
                        warn!(
                            "Failed to process revert for bundle transaction {tx_hash:?}: {e:#?}"
                        );
                    }

                    self.emit(
                        BuilderEvent::transaction_mined(
                            self.builder_tag.clone(),
                            tx_hash,
                            nonce,
                            block_number,
                        ),
                        &pinned,
                    );
                    state.bundle_mined(block_number, attempt_number, tx_hash);
                }
                TrackerUpdate::LatestTxDropped { nonce } => {
                    info!("Latest transaction dropped, starting new bundle attempt");
                    self.emit(
                        BuilderEvent::latest_transaction_dropped(self.builder_tag.clone(), nonce),
                        &pinned,
                    );
                    self.increment_counter("builder_bundle_txns_dropped", &pinned, 1);
                    // try again, increasing fees
                    state.update(InnerState::Building(inner.to_building()));
                }
                TrackerUpdate::NonceUsedForOtherTx { nonce } => {
                    info!("Nonce used externally, starting new bundle attempt");
                    self.emit(
                        BuilderEvent::nonce_used_for_other_transaction(
                            self.builder_tag.clone(),
                            nonce,
                        ),
                        &pinned,
                    );
                    self.increment_counter("builder_bundle_txns_nonce_used", &pinned, 1);
                    state.reset();
                }
            }
        } else if state.block_number() >= inner.until {
            // start replacement, don't wait for trigger. Continue
            // to attempt until there are no longer any UOs priced high enough
            // to bundle.
            info!(
                "Not mined after {} blocks, increasing fees, attempt: {}",
                self.settings.max_blocks_to_wait_for_mine,
                inner.fee_increase_count + 1
            );
            self.increment_counter("builder_bundle_txn_fee_increases", &pinned, 1);
            state.update(InnerState::Building(inner.to_building()))
        }

        Ok(())
    }

    async fn handle_cancelling_state<TRIG: Trigger>(
        &mut self,
        state: &mut SenderMachineState<T, TRIG>,
        inner: CancellingState,
    ) -> anyhow::Result<()> {
        let pinned = self.assigner.pinned_proposer(self.sender_eoa);

        info!(
            "Cancelling last transaction, attempt {}",
            inner.fee_increase_count
        );

        // Use the tracker's required_fees as a floor so the cancellation tx
        // is priced above any pending transaction (avoids a wasted ReplacementUnderpriced round-trip).
        let required_fees = state.transaction_tracker.get_state()?.required_fees;
        let (estimated_fees, _) = match self
            .fee_estimator
            .required_bundle_fees(state.block_hash(), required_fees)
            .await
        {
            Ok(fees) => fees,
            Err(e) => {
                warn!("Fee estimation failed during cancellation, using defaults: {e:?}");
                Default::default()
            }
        };

        let cancel_res = state
            .transaction_tracker
            .cancel_transaction(estimated_fees)
            .await;

        match cancel_res {
            Ok(Some(_)) => {
                info!("Cancellation transaction sent, waiting for confirmation");
                self.increment_counter("builder_cancellation_txns_sent", &pinned, 1);

                state.update(InnerState::CancelPending(inner.to_cancel_pending(
                    state.block_number() + self.settings.max_blocks_to_wait_for_mine,
                )));
            }
            Ok(None) => {
                info!("Soft cancellation or no transaction to cancel, starting new bundle attempt");
                // release all operations after the soft cancellation
                self.assigner.release_all(self.sender_eoa);
                self.increment_counter("builder_soft_cancellations", &pinned, 1);
                state.reset();
            }
            Err(TransactionTrackerError::Sender(
                TxSenderError::Rejected
                | TxSenderError::Underpriced
                | TxSenderError::ReplacementUnderpriced,
            )) => {
                info!(
                    "Transaction underpriced/rejected during cancellation, trying again. {cancel_res:?}"
                );
                if inner.fee_increase_count >= self.settings.max_cancellation_fee_increases {
                    // abandon the cancellation
                    warn!(
                        "Abandoning cancellation after max fee increases {}, starting new bundle attempt",
                        inner.fee_increase_count
                    );
                    self.increment_counter("builder_cancellations_abandoned", &pinned, 1);
                    self.assigner.release_all(self.sender_eoa);
                    state.reset();
                } else {
                    // Increase fees again
                    info!(
                        "Cancellation increasing fees, attempt: {}",
                        inner.fee_increase_count + 1
                    );
                    state.update(InnerState::Cancelling(inner.to_self()));
                }
            }
            Err(TransactionTrackerError::Sender(TxSenderError::NonceTooLow)) => {
                // reset the transaction tracker and try again
                info!("Nonce too low during cancellation, starting new bundle attempt");
                self.assigner.release_all(self.sender_eoa);
                state.reset();
            }
            Err(TransactionTrackerError::Sender(TxSenderError::InsufficientFunds)) => {
                error!("Insufficient funds during cancellation, starting new bundle attempt");
                self.increment_counter("builder_cancellation_txns_failed", &pinned, 1);
                self.assigner.release_all(self.sender_eoa);
                state.reset();
            }
            Err(TransactionTrackerError::Sender(TxSenderError::ConditionNotMet)) => {
                error!(
                    "Unexpected condition not met during cancellation, starting new bundle attempt"
                );
                self.increment_counter("builder_cancellation_txns_failed", &pinned, 1);
                self.assigner.release_all(self.sender_eoa);
                state.reset();
            }
            Err(e) => {
                error!("Failed to cancel transaction, moving back to building state: {e:#?}");
                self.increment_counter("builder_cancellation_txns_failed", &pinned, 1);
                self.assigner.release_all(self.sender_eoa);
                state.reset();
            }
        }

        Ok(())
    }

    async fn handle_cancel_pending_state<TRIG: Trigger>(
        &mut self,
        state: &mut SenderMachineState<T, TRIG>,
        inner: CancelPendingState,
        tracker_update: Option<TrackerUpdate>,
    ) -> anyhow::Result<()> {
        let pinned = self.assigner.pinned_proposer(self.sender_eoa);

        // check for transaction update
        if let Some(update) = tracker_update {
            match update {
                TrackerUpdate::Mined {
                    gas_used,
                    gas_price,
                    ..
                } => {
                    let fee = gas_used
                        .zip(gas_price)
                        .map(|(used, price)| used as u128 * price);
                    info!("Cancellation transaction mined. Price (wei) {fee:?}");
                    self.increment_counter("builder_cancellation_txns_mined", &pinned, 1);
                    if let Some(fee) = fee {
                        self.increment_counter(
                            "builder_cancellation_txns_total_fee",
                            &pinned,
                            fee.min(u64::MAX as u128) as u64,
                        );
                    };
                }
                TrackerUpdate::LatestTxDropped { .. } => {
                    // If a cancellation gets dropped, move to bundling state as there is no
                    // longer a pending transaction
                    info!("Cancellation transaction dropped, starting new bundle attempt");
                }
                TrackerUpdate::NonceUsedForOtherTx { .. } => {
                    // If a nonce is used externally, move to bundling state as there is no longer
                    // a pending transaction
                    info!("Nonce used externally while cancelling, starting new bundle attempt");
                }
            }
            state.reset();
        } else if state.block_number() >= inner.until {
            if inner.fee_increase_count >= self.settings.max_cancellation_fee_increases {
                // abandon the cancellation
                // release all operations after the cancellation abandonment
                self.assigner.release_all(self.sender_eoa);
                warn!(
                    "Abandoning cancellation after max fee increases {}, starting new bundle attempt",
                    inner.fee_increase_count
                );
                self.increment_counter("builder_cancellations_abandoned", &pinned, 1);
                state.reset();
            } else {
                // start replacement, don't wait for trigger
                info!(
                    "Cancellation not mined after {} blocks, increasing fees, attempt: {}",
                    self.settings.max_blocks_to_wait_for_mine,
                    inner.fee_increase_count + 1
                );
                state.update(InnerState::Cancelling(inner.to_cancelling()));
            }
        }

        Ok(())
    }

    async fn send_bundle<TRIG: Trigger>(
        &mut self,
        state: &mut SenderMachineState<T, TRIG>,
        fee_increase_count: u64,
    ) -> anyhow::Result<SendBundleAttemptResult> {
        let Some(block_timestamp) = state.block_timestamp() else {
            return Ok(SendBundleAttemptResult::NoBlockTimestamp);
        };

        // Get tracker state first to pass required_fees to assign_work
        let TrackerState {
            nonce,
            required_fees,
            balance,
        } = state.transaction_tracker.get_state()?;

        // Estimate fresh fees, using tracker's required_fees as a floor so the
        // 10% replacement bump is respected when a prior tx exists.
        let (bundle_fees, base_fee) = self
            .fee_estimator
            .required_bundle_fees(state.block_hash(), required_fees)
            .await?;
        let is_replacement = fee_increase_count > 0;
        let required_op_fees = if is_replacement {
            bundle_fees
        } else {
            self.fee_estimator.required_op_fees(bundle_fees)
        };
        let assignment = self
            .assigner
            .assign_work(
                self.entry_point,
                self.sender_eoa,
                state.block_number(),
                required_op_fees,
            )
            .await?;

        let result = match assignment {
            AssignmentResult::Assigned(assignment) => {
                let entry_point = assignment.entry_point;
                let filter_id = assignment.filter_id;
                let ops = assignment.operations;

                if assignment.is_isolation {
                    let hashes: Vec<B256> = ops.iter().map(|op| op.uo.hash()).collect();
                    info!("Sending isolation bundle for suspect ops {hashes:?}");
                }

                // Build and send bundle. Keep this as a single result path so assigner
                // cleanup runs for all outcomes, including hard errors.
                let proposer_key = (entry_point, filter_id.clone());
                if let Err(e) = self.check_entry_point(&state.transaction_tracker, entry_point) {
                    Err(e)
                } else if let Some(proposer) = self.proposers.get(&proposer_key) {
                    // Clear condition_not_met once make_bundle completes (success or
                    // NoOperationsAfterFeeFilter), and keep it set for hard failures so the
                    // next attempt still re-checks conditions.
                    let condition_not_met = state.condition_not_met;
                    match proposer
                        .make_bundle(BundleProposalRequest {
                            ops,
                            sender_eoa: self.sender_eoa,
                            nonce,
                            block_hash: state.block_hash(),
                            block_timestamp,
                            max_bundle_fee: balance,
                            bundle_fees,
                            base_fee,
                            required_op_fees,
                            condition_not_met,
                        })
                        .await
                    {
                        Ok(bundle_data) => {
                            state.condition_not_met = false;
                            self.send_bundle_from_data(
                                state,
                                entry_point,
                                bundle_data,
                                nonce,
                                fee_increase_count,
                            )
                            .await
                        }
                        Err(BundleProposerError::NoOperationsAfterFeeFilter) => {
                            state.condition_not_met = false;
                            Ok(SendBundleAttemptResult::NoOperationsAfterFeeFilter)
                        }
                        // Bailed out before `check_conditions_met` ran, so leave
                        // `condition_not_met` set for the next attempt.
                        Err(BundleProposerError::SimulationUnderpriced) => {
                            Ok(SendBundleAttemptResult::SimulationUnderpriced)
                        }
                        // The node rejected the bundle's simulation as it would the
                        // transaction's submission, so it is handled as that would be
                        Err(BundleProposerError::InsufficientFunds) => {
                            self.increment_counter_ep(
                                "builder_bundle_txn_insufficient_funds",
                                entry_point,
                                1,
                            );
                            error!("Bundle simulation insufficient funds");
                            Ok(SendBundleAttemptResult::InsufficientFunds)
                        }
                        Err(e) => Err(anyhow::anyhow!("Failed to make bundle: {e:?}")),
                    }
                } else {
                    Err(anyhow::anyhow!(
                        "Unknown entrypoint config: {entry_point:?}, filter_id: {filter_id:?}"
                    ))
                }
            }
            AssignmentResult::NoOperations => Ok(SendBundleAttemptResult::NoOperationsInitially),
            AssignmentResult::NoOperationsAfterFeeFilter => {
                Ok(SendBundleAttemptResult::NoOperationsAfterFeeFilter)
            }
        };

        // Confirm senders used in successful bundles, drop all unused locks.
        // Lock release policy (release_all vs keep-for-retry) is handled by
        // handle_building_state which has state-machine context.
        match &result {
            Ok(SendBundleAttemptResult::Success(ops)) => {
                self.assigner
                    .confirm_senders_drop_unused(self.sender_eoa, ops.iter().map(|op| &op.0))?;
            }
            _ => {
                self.assigner
                    .confirm_senders_drop_unused(self.sender_eoa, &[])?;
            }
        }

        result
    }

    /// In the mapping layout, refuse to build a bundle for any entry point other than this
    /// builder's own, and check that the leased signer belongs to it. A no-op in the
    /// legacy layout.
    fn check_entry_point(&self, tracker: &T, entry_point: Address) -> anyhow::Result<()> {
        let Some(expected) = self.entry_point else {
            return Ok(());
        };
        let actual = self.chain_spec.entry_point_version(entry_point);
        if actual != Some(expected) {
            error!(
                "Builder {} serves entry point {} but was assigned work for {entry_point:?}",
                self.builder_tag,
                entry_point_name(expected)
            );
            anyhow::bail!(
                "builder for entry point {} was assigned work for {entry_point:?}",
                entry_point_name(expected)
            );
        }
        tracker.ensure_entry_point(expected)
    }

    /// Sends a bundle using BundleData from the type-erased proposer.
    async fn send_bundle_from_data<TRIG: Trigger>(
        &mut self,
        state: &mut SenderMachineState<T, TRIG>,
        entry_point: Address,
        bundle_data: BundleData,
        nonce: u64,
        fee_increase_count: u64,
    ) -> anyhow::Result<SendBundleAttemptResult> {
        // Handle rejected ops and entity updates
        let remove_ops_future = async {
            if bundle_data.rejected_ops.is_empty() {
                return;
            }
            let result = self
                .pool
                .remove_ops(entry_point, bundle_data.rejected_ops.clone())
                .await;
            if let Err(error) = result {
                error!("Failed to remove rejected ops from pool: {error}");
            }
        };

        let update_entities_future = async {
            if bundle_data.entity_updates.is_empty() {
                return;
            }
            let result = self
                .pool
                .update_entities(entry_point, bundle_data.entity_updates.clone())
                .await;
            if let Err(error) = result {
                error!("Failed to update entities in pool: {error}");
            }
        };

        let mark_suspect_future = self.report_bundle_outcome(
            entry_point,
            bundle_data.suspect_op_hashes.clone(),
            BundleOutcome::MarkSuspect,
        );

        // Remove rejected ops before updating entities: an entity ban removes every op
        // using the entity, and would otherwise record those ops without their rejection
        // reason.
        let remove_then_update_entities = async {
            remove_ops_future.await;
            update_entities_future.await;
        };

        join!(remove_then_update_entities, mark_suspect_future);

        // Check if bundle is empty
        if bundle_data.is_empty() {
            if !bundle_data.rejected_ops.is_empty()
                || !bundle_data.suspect_op_hashes.is_empty()
                || !bundle_data.entity_updates.is_empty()
            {
                info!(
                    "Empty bundle with {} rejected ops, {} suspect ops, and {} rejected entities.",
                    bundle_data.rejected_ops.len(),
                    bundle_data.suspect_op_hashes.len(),
                    bundle_data.entity_updates.len()
                );
            }
            self.emit_for_entrypoint(
                entry_point,
                BuilderEvent::formed_bundle(
                    self.builder_tag.clone(),
                    None,
                    nonce,
                    fee_increase_count,
                    Some(bundle_data.gas_fees),
                ),
            );
            return Ok(SendBundleAttemptResult::NoOperationsAfterSimulation);
        }

        let tx = bundle_data.tx;
        let gas_fees = bundle_data.gas_fees;
        let ops = bundle_data.ops;

        let num_rejected = bundle_data.rejected_ops.len();
        let num_suspect = bundle_data.suspect_op_hashes.len();
        let num_updated_entities = bundle_data.entity_updates.len();
        info!(
            "Selected bundle for {entry_point:?}: nonce: {nonce:?}. Ops: {ops:?}. Num rejected: {num_rejected}. Num suspect: {num_suspect}. Num updated entities: {num_updated_entities}"
        );

        // Send the transaction
        let send_result = state
            .transaction_tracker
            .send_transaction(
                tx.clone(),
                &bundle_data.expected_storage,
                state.block_number(),
            )
            .await;
        self.increment_counter_ep("builder_bundle_txns_sent", entry_point, 1);

        let bundle_data_size = tx.input.input().map_or(0, |data| data.len());
        let tx_size = eth::calculate_transaction_size(
            bundle_data_size,
            tx.authorization_list.as_ref().map_or(0, |list| list.len()),
        );
        self.record_histogram_ep("builder_bundle_txn_size_bytes", entry_point, tx_size as f64);

        let uo_hashes: Vec<B256> = ops.iter().map(|(_, hash)| *hash).collect();

        match send_result {
            Ok(tx_hash) => {
                let ops = Arc::new(ops);

                self.provider_event_signal.record_success();

                self.emit_for_entrypoint(
                    entry_point,
                    BuilderEvent::formed_bundle(
                        self.builder_tag.clone(),
                        Some(BundleTxDetails {
                            tx_hash,
                            tx,
                            ops: ops.clone(),
                        }),
                        nonce,
                        fee_increase_count,
                        Some(gas_fees),
                    ),
                );

                self.report_bundle_outcome(entry_point, uo_hashes.clone(), BundleOutcome::Success)
                    .await;

                // Notify the pool about the pending bundle
                if let Err(e) = self
                    .pool
                    .notify_pending_bundle(
                        entry_point,
                        tx_hash,
                        state.block_number(),
                        self.sender_eoa,
                        uo_hashes,
                    )
                    .await
                {
                    warn!("Failed to notify pool of pending bundle: {e:?}");
                }

                Ok(SendBundleAttemptResult::Success(ops))
            }
            Err(TransactionTrackerError::Sender(error)) => {
                match error.classify() {
                    // Terminal errors definitively reject the transaction and
                    // are excluded from the provider-health window.
                    RpcOutcomeClass::Terminal => {
                        self.report_bundle_outcome(
                            entry_point,
                            uo_hashes,
                            BundleOutcome::TerminalFailure,
                        )
                        .await;
                    }
                    RpcOutcomeClass::NonTerminal => {
                        // Record before reporting so the report is gated by
                        // the freshest signal state, including an event this
                        // failure itself triggers.
                        self.provider_event_signal.record_failure();
                        self.report_bundle_outcome(
                            entry_point,
                            uo_hashes,
                            BundleOutcome::NonTerminalFailure,
                        )
                        .await;
                    }
                    // Neutral errors have dedicated handling below and are
                    // evidence of neither poison nor provider health.
                    RpcOutcomeClass::Neutral => {}
                }
                match error {
                    TxSenderError::NonceTooLow => {
                        self.increment_counter_ep(
                            "builder_bundle_txn_nonce_too_low",
                            entry_point,
                            1,
                        );
                        warn!("Bundle attempt nonce too low");
                        Ok(SendBundleAttemptResult::NonceTooLow)
                    }
                    TxSenderError::Underpriced => {
                        self.increment_counter_ep("builder_bundle_txn_underpriced", entry_point, 1);
                        warn!("Bundle attempt underpriced");
                        Ok(SendBundleAttemptResult::Underpriced)
                    }
                    TxSenderError::ReplacementUnderpriced => {
                        self.increment_counter_ep(
                            "builder_bundle_replacement_underpriced",
                            entry_point,
                            1,
                        );
                        warn!("Bundle attempt replacement transaction underpriced");
                        Ok(SendBundleAttemptResult::ReplacementUnderpriced)
                    }
                    TxSenderError::ConditionNotMet => {
                        self.increment_counter_ep(
                            "builder_bundle_txn_condition_not_met",
                            entry_point,
                            1,
                        );
                        warn!("Bundle attempt condition not met");
                        Ok(SendBundleAttemptResult::ConditionNotMet)
                    }
                    TxSenderError::RateLimited(error) => {
                        debug!("Bundle attempt rate limited by submission endpoint: {error}");
                        Ok(SendBundleAttemptResult::RateLimited)
                    }
                    TxSenderError::Rejected => {
                        self.increment_counter_ep("builder_bundle_txn_rejected", entry_point, 1);
                        warn!("Bundle attempt rejected");
                        Ok(SendBundleAttemptResult::Rejected)
                    }
                    TxSenderError::InsufficientFunds => {
                        self.increment_counter_ep(
                            "builder_bundle_txn_insufficient_funds",
                            entry_point,
                            1,
                        );
                        error!("Bundle attempt insufficient funds");
                        Ok(SendBundleAttemptResult::InsufficientFunds)
                    }
                    TxSenderError::IntrinsicGasTooLow => {
                        let tx_bytes = tx.input.input().map_or_else(
                            || String::from("0x"),
                            |data| format!("0x{}", hex::encode(data)),
                        );
                        error!("Bundle transaction intrinsic gas too low: tx_bytes={tx_bytes}");
                        Err(anyhow::anyhow!("intrinsic gas too low"))
                    }
                    error @ (TxSenderError::TerminalRpcError { .. }
                    | TxSenderError::UnrecognizedRpc { .. }
                    | TxSenderError::SenderUnavailable(_)
                    | TxSenderError::SoftCancelFailed
                    | TxSenderError::Other(_)) => {
                        error!("Failed to send bundle: {error}");
                        Err(error.into())
                    }
                }
            }
            Err(TransactionTrackerError::Other(e)) => {
                error!("Failed to send bundle with unexpected tracker error: {e:?}");
                Err(e)
            }
        }
    }

    /// Emits an event for a specific entrypoint (used for shared signer support)
    fn emit_for_entrypoint(&self, entry_point: Address, event: BuilderEvent) {
        let _ = self
            .event_sender
            .send(WithEntryPoint { entry_point, event });
    }

    async fn remove_ops_from_pool_by_hash(
        &self,
        ep_address: Address,
        ops: Vec<OpToRemove>,
    ) -> anyhow::Result<()> {
        self.pool
            .remove_ops(ep_address, ops)
            .await
            .context("builder should remove rejected ops from pool")
    }

    /// Reports the final outcome of a bundle submission attempt to the pool for
    /// poison user operation tracking. Best effort: failures are logged.
    async fn report_bundle_outcome(
        &self,
        entry_point: Address,
        ops: Vec<B256>,
        outcome: BundleOutcome,
    ) {
        if ops.is_empty() {
            return;
        }

        let outcome_metric = match outcome {
            BundleOutcome::Success => "builder_bundle_outcome_success",
            BundleOutcome::NonTerminalFailure => "builder_bundle_outcome_non_terminal_failure",
            BundleOutcome::TerminalFailure => "builder_bundle_outcome_terminal_failure",
            BundleOutcome::MarkSuspect => "builder_bundle_outcome_mark_suspect",
        };
        self.increment_counter_ep(outcome_metric, entry_point, 1);

        if let Err(error) = self
            .pool
            .report_bundle_outcome(
                entry_point,
                ops,
                outcome,
                self.provider_event_signal.is_active(),
            )
            .await
        {
            self.increment_counter_ep("builder_bundle_outcome_report_failed", entry_point, 1);
            warn!("Failed to report bundle outcome to pool: {error}");
        }
    }

    async fn process_revert(
        &self,
        tx_hash: B256,
        pinned_proposer: &Option<ProposerKey>,
    ) -> anyhow::Result<()> {
        warn!("Bundle transaction {tx_hash:?} reverted onchain");

        let proposer_key = pinned_proposer
            .clone()
            .context("No entry point for revert processing")?;
        let ep_address = proposer_key.0;

        let filter_id = &proposer_key.1;
        let proposer = self.proposers.get(&proposer_key).context(format!(
            "Unknown entry point config: {ep_address:?}, filter_id: {filter_id:?}"
        ))?;

        let outcome = proposer.process_revert(tx_hash).await?;

        self.report_bundle_outcome(
            ep_address,
            outcome.to_mark_suspect,
            BundleOutcome::MarkSuspect,
        )
        .await;

        self.remove_ops_from_pool_by_hash(ep_address, outcome.to_remove)
            .await
    }

    fn emit(&self, event: BuilderEvent, pinned_proposer: &Option<ProposerKey>) {
        // Use the pinned proposer entry point, defaulting to zero address if none
        let entry_point = pinned_proposer
            .as_ref()
            .map(|(addr, _)| *addr)
            .unwrap_or(Address::ZERO);
        let _ = self
            .event_sender
            .send(WithEntryPoint { entry_point, event });
    }
}

struct SenderMachineState<T, TRIG> {
    trigger: TRIG,
    pub transaction_tracker: T,
    send_bundle_response: Option<oneshot::Sender<SendBundleResult>>,
    inner: InnerState,
    requires_reset: bool,
    /// Flag indicating a condition was not met on last bundle attempt
    /// Passed to proposer on next make_bundle call to re-check conditions
    condition_not_met: bool,
}

impl<T: TransactionTracker, TRIG: Trigger> SenderMachineState<T, TRIG> {
    fn new(trigger: TRIG, transaction_tracker: T) -> Self {
        Self {
            trigger,
            transaction_tracker,
            send_bundle_response: None,
            inner: InnerState::new(),
            requires_reset: false,
            condition_not_met: false,
        }
    }

    // Custom update function, use to move to a non-building state
    fn update(&mut self, inner: InnerState) {
        self.inner = inner;
    }

    /*
     * Reset moves
     */

    /// Returns true when the sender is idle: no pending transactions and waiting
    /// for the next block trigger before attempting another bundle. This is the
    /// only state in which the signer can be safely released.
    fn is_signer_releasable(&self) -> bool {
        matches!(
            self.inner,
            InnerState::Building(BuildingState {
                wait_for_trigger: true,
                ..
            })
        ) && !self.requires_reset
    }

    // Move to the initial state, will wait for the next trigger.
    // Preserves the transaction tracker state.
    fn initial(&mut self) {
        self.condition_not_met = false;
        self.inner = InnerState::new();
    }

    // Resets the state and transaction tracker, doesn't wait for next trigger.
    // Callers must ensure `assigner.release_all()` is called in the same iteration
    // to avoid leaking sender locks. The release may happen before or after this call
    // since reset is lazy (it sets a flag that takes effect in `wait_for_trigger`).
    fn reset(&mut self) {
        self.requires_reset = true;
        self.condition_not_met = false;
        let building_state = BuildingState {
            wait_for_trigger: false,
            fee_increase_count: 0,
            underpriced_info: None,
        };
        self.inner = InnerState::Building(building_state);
    }

    /*
     * Completion moves, these always end back at the Building state and send a result.
     */

    // Sends an error result and moves to initial state
    fn bundle_error(&mut self, err: anyhow::Error) {
        self.send_result(SendBundleResult::Error(err));
        self.initial();
    }

    // Sends a success result and moves to initial state
    //
    // In auto mode, will not wait for trigger and will move to the next bundle.
    // In manual mode, will wait for the next trigger
    fn bundle_mined(&mut self, block_number: u64, attempt_number: u64, tx_hash: B256) {
        self.send_result(SendBundleResult::Success {
            block_number,
            attempt_number,
            tx_hash,
        });
        self.condition_not_met = false;
        self.update(InnerState::Building(BuildingState {
            wait_for_trigger: self.trigger.builder_must_wait_for_trigger(),
            fee_increase_count: 0,
            underpriced_info: None,
        }));
    }

    // The bundle validation call was rejected on fees before it executed.
    //
    // Nothing was submitted and no pool state changed, so wait for the next trigger
    // and rebuild. Fees are re-read from the chain on the next attempt, which is what
    // recovers from a genuine base fee move; there is no submitted transaction to
    // replace, so `fee_increase_count` is left alone. `condition_not_met` is preserved
    // because the rebuild still needs to re-check conditions.
    fn simulation_underpriced(&mut self) {
        self.retry_on_next_trigger(anyhow::anyhow!(
            "bundle validation call rejected as underpriced"
        ));
    }

    // Nothing was submitted: report the error and rebuild on the next trigger, keeping the
    // fee increase count, underpriced info and `condition_not_met`.
    fn retry_on_next_trigger(&mut self, error: anyhow::Error) {
        self.send_result(SendBundleResult::Error(error));

        self.inner = match &self.inner {
            InnerState::Building(s) => InnerState::Building(BuildingState {
                wait_for_trigger: true,
                fee_increase_count: s.fee_increase_count,
                underpriced_info: s.underpriced_info,
            }),
            _ => {
                panic!(
                    "invalid state transition, retry_on_next_trigger called when not in building state"
                )
            }
        }
    }

    // No operations are available, send result, move to initial state
    // Preserves fee/underpriced info for further rounds.
    fn no_operations(&mut self) {
        self.send_result(SendBundleResult::NoOperationsInitially);
        self.condition_not_met = false;

        self.inner = match &self.inner {
            InnerState::Building(s) => InnerState::Building(BuildingState {
                wait_for_trigger: true,
                fee_increase_count: s.fee_increase_count,
                underpriced_info: s.underpriced_info,
            }),
            _ => {
                panic!("invalid state transition, no_operations called when not in building state")
            }
        }
    }

    /*
     * Helpers
     */

    async fn wait_for_trigger(&mut self) -> anyhow::Result<Option<TrackerUpdate>> {
        if self.requires_reset {
            self.transaction_tracker.reset().await;
            self.requires_reset = false;
        }

        match &self.inner {
            InnerState::Building(s) => {
                if !s.wait_for_trigger {
                    return Ok(None);
                }

                self.send_bundle_response = self.trigger.wait_for_trigger().await?;

                let Some(update) = self.find_address_update() else {
                    return Ok(None);
                };

                self.transaction_tracker
                    .process_update(&update)
                    .await
                    .map_err(|e| anyhow::anyhow!("transaction tracker update error {e:?}"))
            }
            InnerState::Pending(..) | InnerState::CancelPending(..) => {
                self.trigger.wait_for_block().await?;

                let Some(update) = self.find_address_update() else {
                    return Ok(None);
                };

                self.transaction_tracker
                    .process_update(&update)
                    .await
                    .map_err(|e| anyhow::anyhow!("transaction tracker update error {e:?}"))
            }
            InnerState::Cancelling(..) => Ok(None),
        }
    }

    fn block_number(&self) -> u64 {
        self.trigger.last_block().block_number
    }

    fn block_hash(&self) -> B256 {
        self.trigger.last_block().block_hash
    }

    fn block_timestamp(&self) -> Option<u64> {
        self.trigger.last_block().block_timestamp
    }

    fn send_result(&mut self, result: SendBundleResult) {
        if let Some(r) = self.send_bundle_response.take()
            && r.send(result).is_err()
        {
            error!("Failed to send bundle result to manual caller");
        }
    }

    fn find_address_update(&self) -> Option<AddressUpdate> {
        self.trigger
            .last_block()
            .address_updates
            .iter()
            .find(|u| u.address == self.transaction_tracker.address())
            .cloned()
    }
}

// State of the sender loop
enum InnerState {
    // Building a bundle, optionally waiting for a trigger to send it
    Building(BuildingState),
    // Waiting for a bundle to be mined
    Pending(PendingState),
    // Cancelling the last transaction
    Cancelling(CancellingState),
    // Waiting for a cancellation transaction to be mined
    CancelPending(CancelPendingState),
}

impl InnerState {
    fn new() -> Self {
        InnerState::Building(BuildingState {
            wait_for_trigger: true,
            fee_increase_count: 0,
            underpriced_info: None,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct BuildingState {
    wait_for_trigger: bool,
    fee_increase_count: u64,
    underpriced_info: Option<UnderpricedInfo>,
}

#[derive(Debug, Clone, Copy)]
struct UnderpricedInfo {
    since_block: u64,
    rounds: u64,
}

impl BuildingState {
    // Transition to pending state
    fn to_pending(self, until: u64) -> PendingState {
        PendingState {
            until,
            fee_increase_count: self.fee_increase_count,
        }
    }

    // Transition to cancelling state
    fn to_cancelling(self) -> CancellingState {
        CancellingState {
            fee_increase_count: 0,
        }
    }

    // Retry the build
    fn retry(mut self) -> Self {
        self.wait_for_trigger = false;
        self
    }

    // Mark as underpriced
    //
    // The next state will wait for a trigger to reduce bundle building loops
    fn underpriced(self, block_number: u64) -> Self {
        let ui = if let Some(underpriced_info) = self.underpriced_info {
            underpriced_info
        } else {
            UnderpricedInfo {
                since_block: block_number,
                rounds: 1,
            }
        };

        BuildingState {
            wait_for_trigger: true,
            fee_increase_count: self.fee_increase_count + 1,
            underpriced_info: Some(ui),
        }
    }

    // Finalize an underpriced round.
    //
    // This will clear out the count of fee increases and increment the count of underpriced rounds.
    // Use this when we are in an underpriced state, but there are no longer any UOs available to bundle.
    fn underpriced_round(self) -> Self {
        let mut underpriced_info = self
            .underpriced_info
            .expect("underpriced_info must be Some when calling underpriced_round");
        underpriced_info.rounds += 1;

        BuildingState {
            wait_for_trigger: true,
            fee_increase_count: 0,
            underpriced_info: Some(underpriced_info),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingState {
    until: u64,
    fee_increase_count: u64,
}

impl PendingState {
    fn to_building(self) -> BuildingState {
        BuildingState {
            wait_for_trigger: false,
            fee_increase_count: self.fee_increase_count + 1,
            underpriced_info: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CancellingState {
    fee_increase_count: u64,
}

impl CancellingState {
    fn to_self(mut self) -> Self {
        self.fee_increase_count += 1;
        self
    }

    fn to_cancel_pending(self, until: u64) -> CancelPendingState {
        CancelPendingState {
            until,
            fee_increase_count: self.fee_increase_count,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CancelPendingState {
    until: u64,
    fee_increase_count: u64,
}

impl CancelPendingState {
    fn to_cancelling(self) -> CancellingState {
        CancellingState {
            fee_increase_count: self.fee_increase_count + 1,
        }
    }
}

#[async_trait]
#[cfg_attr(test, automock)]
trait Trigger {
    // Wait for the next trigger to send a bundle
    // In auto mode this is a timer tick, once the first block has arrived. In manual mode it is a
    // manual trigger. New blocks are recorded but don't trigger on their own.
    async fn wait_for_trigger(
        &mut self,
    ) -> anyhow::Result<Option<oneshot::Sender<SendBundleResult>>>;

    // Wait for the next block
    async fn wait_for_block(&mut self) -> anyhow::Result<NewHead>;

    // Whether the builder must wait for a trigger to send a bundle
    //
    // When in auto mode the builder doesn't need to wait for a trigger to send a bundle
    fn builder_must_wait_for_trigger(&self) -> bool;

    // Get the last block processed by the trigger
    fn last_block(&self) -> &NewHead;
}

struct BundleSenderTrigger {
    bundling_mode: BundlingMode,
    block_rx: UnboundedReceiver<NewHead>,
    bundle_action_receiver: mpsc::Receiver<BundleSenderAction>,
    timer: tokio::time::Interval,
    last_block: NewHead,
    // False until the first block arrives. Until then `last_block` is a placeholder with no
    // timestamp, so there is no gas schedule to build a bundle with.
    has_block: bool,
}

#[async_trait]
impl Trigger for BundleSenderTrigger {
    async fn wait_for_trigger(
        &mut self,
    ) -> anyhow::Result<Option<oneshot::Sender<SendBundleResult>>> {
        let mut send_bundle_response: Option<oneshot::Sender<SendBundleResult>> = None;
        self.timer.reset();

        loop {
            // Loop arms:
            // 1 - new block
            //      - Record it as the last block. A block doesn't send a bundle on its own
            // 2 - timer tick, enabled once the first block has arrived
            //      - If auto mode, send next bundle
            // 3 - action recv
            //      - If change mode, change and restart loop
            //      - If send bundle and manual mode, send next bundle
            tokio::select! {
                b = self.block_rx.recv() => {
                    let Some(b) = b else {
                        error!("Block stream closed");
                        bail!("Block stream closed");
                    };

                    self.set_last_block(b);
                },
                // Until the first block there is no timestamp to select a gas schedule with.
                // The interval bursts missed ticks, so once a block arrives an overdue tick
                // fires at once.
                _ = self.timer.tick(), if self.has_block => {
                    match self.bundling_mode {
                        BundlingMode::Manual => continue,
                        BundlingMode::Auto => break,
                    }
                },
                a = self.bundle_action_receiver.recv() => {
                    match a {
                        Some(BundleSenderAction::ChangeMode(mode)) => {
                            info!("changing bundling mode to {mode:?}");
                            self.bundling_mode = mode;
                            continue;
                        },
                        Some(BundleSenderAction::SendBundle(r)) => {
                            match self.bundling_mode {
                                BundlingMode::Manual => {
                                    send_bundle_response = Some(r.responder);
                                    break;
                                },
                                BundlingMode::Auto => {
                                    error!("Received bundle send action while in auto mode, ignoring");
                                    continue;
                                }
                            }
                        },
                        None => {
                            error!("Bundle action recv closed");
                            bail!("Bundle action recv closed");
                        }
                    }
                }
            };
        }

        self.consume_blocks()?;

        Ok(send_bundle_response)
    }

    async fn wait_for_block(&mut self) -> anyhow::Result<NewHead> {
        let block = self
            .block_rx
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("Block stream closed"))?;
        self.set_last_block(block);
        self.consume_blocks()?;
        Ok(self.last_block.clone())
    }

    fn builder_must_wait_for_trigger(&self) -> bool {
        match self.bundling_mode {
            BundlingMode::Manual => true,
            BundlingMode::Auto => false,
        }
    }

    fn last_block(&self) -> &NewHead {
        &self.last_block
    }
}

impl BundleSenderTrigger {
    async fn new<T: TaskSpawner>(
        task_spawner: &T,
        bundle_action_receiver: mpsc::Receiver<BundleSenderAction>,
        timer_interval: Duration,
        heads_rx: broadcast::Receiver<Arc<NewHead>>,
    ) -> anyhow::Result<Self> {
        let (block_tx, block_rx) = mpsc::unbounded_channel();

        task_spawner.spawn_critical(
            "block stream",
            Box::pin(Self::block_stream_task(heads_rx, block_tx)),
        );

        Ok(Self {
            bundling_mode: BundlingMode::Auto,
            block_rx,
            bundle_action_receiver,
            timer: tokio::time::interval(timer_interval),
            // Placeholder until the first block arrives (see `has_block`)
            last_block: NewHead {
                block_hash: B256::ZERO,
                block_number: 0,
                block_timestamp: None,
                address_updates: vec![],
            },
            has_block: false,
        })
    }

    fn set_last_block(&mut self, block: NewHead) {
        self.last_block = block;
        self.has_block = true;
    }

    async fn block_stream_task(
        mut heads_rx: broadcast::Receiver<Arc<NewHead>>,
        block_tx: UnboundedSender<NewHead>,
    ) {
        loop {
            match heads_rx.recv().await {
                Ok(head) => {
                    // Arc::unwrap_or_clone avoids a heap allocation when this is
                    // the last receiver to consume this particular head.
                    if block_tx.send(Arc::unwrap_or_clone(head)).is_err() {
                        error!("Failed to buffer new block for bundle sender");
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    error!("Shared new-heads broadcast closed");
                    return;
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    // Lagging means we missed some blocks. The sender will act
                    // on the next block it receives; missing a notification is
                    // safe and self-correcting.
                    warn!("Bundle sender new-heads receiver lagged by {n} blocks");
                }
            }
        }
    }

    fn consume_blocks(&mut self) -> anyhow::Result<()> {
        // Consume any other blocks that may have been buffered up
        loop {
            match self.block_rx.try_recv() {
                Ok(b) => {
                    self.set_last_block(b);
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    return Ok(());
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    error!("Block stream closed");
                    bail!("Block stream closed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{U256, address};
    use mockall::Sequence;
    use rundler_provider::LatestFeeEstimate;
    use rundler_task::TokioTaskExecutor;
    use rundler_types::{
        EntityInfos, GasFees, UserOperationPermissions, ValidTimeRange,
        chain::ChainSpec,
        pool::{AddressUpdate, MockPool, PoolOperation, PoolOperationSummary},
        v0_6::UserOperation,
    };
    use tokio::sync::{broadcast, mpsc};

    use super::*;
    use crate::{
        assigner::{AssignmentResult, EntrypointInfo, WorkerGroup},
        bundle_proposer::{BundleData, MockBundleProposerT, RevertOutcome},
        bundle_sender::{BundleSenderImpl, MockTrigger},
        transaction_tracker::MockTransactionTracker,
    };

    struct TestFeeEstimator;

    #[async_trait]
    impl FeeEstimator for TestFeeEstimator {
        async fn required_bundle_fees(
            &self,
            _block_hash: B256,
            min_fees: Option<GasFees>,
        ) -> anyhow::Result<(GasFees, u128)> {
            // Return min_fees if provided (simulates floor from tracker),
            // otherwise return zero fees.
            Ok((min_fees.unwrap_or_default(), 0))
        }

        async fn latest_bundle_fees(&self) -> anyhow::Result<(GasFees, u128)> {
            Ok((GasFees::default(), 0))
        }

        async fn latest_fee_estimate(&self) -> anyhow::Result<LatestFeeEstimate> {
            Ok(LatestFeeEstimate {
                block_number: 0,
                base_fee: 0,
                required_base_fee: 0,
                required_priority_fee: 0,
            })
        }

        fn required_op_fees(&self, bundle_fees: GasFees) -> GasFees {
            bundle_fees
        }
    }

    const ENTRY_POINT_ADDRESS_V0_6: Address = address!("5FF137D4b0FDCD49DcA30c7CF57E578a026d2789");
    const ENTRY_POINT_ADDRESS_V0_7: Address = address!("0000000000000000000000000000000000000007");

    #[tokio::test]
    async fn test_empty_send() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        // block 0
        add_trigger_no_update_last_block(&mut mock_trigger, &mut Sequence::new(), 0);

        setup_tracker_default(&mut mock_tracker);
        mock_tracker
            .expect_num_pending_transactions()
            .return_const(0_usize);

        mock_pool
            .expect_get_ops_summaries()
            .times(1)
            .returning(|_, _, _, _| {
                Ok(vec![pool_op_summary(
                    ENTRY_POINT_ADDRESS_V0_6,
                    Address::ZERO,
                )])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .times(1)
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        mock_make_bundle(&mut mock_proposer_t, 1, vec![]);

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        // start in building state
        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);

        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();

        // empty bundle shouldn't move out of building state
        assert!(matches!(
            state.inner,
            InnerState::Building(BuildingState {
                wait_for_trigger: true,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn test_send() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        // block 0
        add_trigger_no_update_last_block(&mut mock_trigger, &mut Sequence::new(), 0);

        setup_tracker_default(&mut mock_tracker);

        mock_pool
            .expect_get_ops_summaries()
            .times(1)
            .returning(|_, _, _, _| {
                Ok(vec![pool_op_summary(
                    ENTRY_POINT_ADDRESS_V0_6,
                    Address::ZERO,
                )])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .times(1)
            .returning(|_, _| Ok(vec![demo_pool_op()]));
        mock_pool
            .expect_notify_pending_bundle()
            .times(1)
            .returning(|_, _, _, _, _| Ok(()));
        mock_pool
            .expect_report_bundle_outcome()
            .withf(|_, ops, outcome, provider_event_active| {
                ops == &[B256::ZERO] && *outcome == BundleOutcome::Success && !provider_event_active
            })
            .times(1)
            .returning(|_, _, _, _| Ok(()));

        mock_make_bundle(&mut mock_proposer_t, 1, vec![(Address::ZERO, B256::ZERO)]);

        // should send the bundle txn
        mock_tracker
            .expect_send_transaction()
            .returning(|_, _, _| Box::pin(async { Ok(B256::ZERO) }));

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        // start in building state
        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);

        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();

        // end in the pending state
        assert!(matches!(
            state.inner,
            InnerState::Pending(PendingState {
                until: 3, // block 0 + wait 3 blocks
                ..
            })
        ));

        // the accepted submission was recorded in the provider-health window
        assert_eq!(sender.provider_event_signal.observations(), 1);
    }

    #[tokio::test]
    async fn test_send_bundle_skips_block_without_timestamp() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        mock_trigger.expect_last_block().return_const(NewHead {
            block_timestamp: None,
            ..new_head(0)
        });
        // no work is assigned or built without a gas schedule
        mock_tracker.expect_get_state().times(0);
        mock_pool.expect_get_ops_summaries().times(0);
        mock_proposer_t.expect_make_bundle().times(0);

        let mut sender = new_sender(mock_proposer_t, mock_pool);
        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);

        let result = sender.send_bundle(&mut state, 0).await.unwrap();
        assert!(matches!(result, SendBundleAttemptResult::NoBlockTimestamp));
    }

    #[tokio::test]
    async fn test_missing_block_timestamp_keeps_pending_replacement() {
        let Mocks {
            mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mock_pool,
        } = new_mocks();

        mock_trigger.expect_last_block().return_const(NewHead {
            block_timestamp: None,
            ..new_head(0)
        });
        mock_tracker
            .expect_num_pending_transactions()
            .return_const(1_usize);
        // the in-flight transaction stays tracked so it can still be replaced
        mock_tracker.expect_reset().times(0);
        mock_tracker.expect_abandon().times(0);

        let mut sender = new_sender(mock_proposer_t, mock_pool);
        let inner = BuildingState {
            wait_for_trigger: false,
            fee_increase_count: 1,
            underpriced_info: None,
        };
        let mut state = new_state_with(mock_trigger, mock_tracker, InnerState::Building(inner));

        sender
            .handle_building_state(&mut state, inner)
            .await
            .unwrap();

        assert!(matches!(
            state.inner,
            InnerState::Building(BuildingState {
                wait_for_trigger: true,
                fee_increase_count: 1,
                underpriced_info: None,
            })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn test_trigger_waits_for_first_block() {
        let (heads_tx, heads_rx) = broadcast::channel(4);
        let (_action_tx, action_rx) = mpsc::channel(1);
        let mut trigger = BundleSenderTrigger::new(
            &TokioTaskExecutor::default(),
            action_rx,
            Duration::from_millis(100),
            heads_rx,
        )
        .await
        .unwrap();

        let mut wait = trigger.wait_for_trigger();

        // ticks before the first block don't trigger: with no block there is no gas schedule
        // to build with
        tokio::time::timeout(Duration::from_secs(1), &mut wait)
            .await
            .expect_err("must not trigger before the first block");

        // the tick is overdue, so the first block triggers at once rather than a tick later.
        // `new_head` has a zero hash, like the start-up placeholder.
        heads_tx.send(Arc::new(new_head(1))).unwrap();
        let start = Instant::now();
        tokio::time::timeout(Duration::from_secs(1), &mut wait)
            .await
            .expect("should trigger once a block has arrived")
            .unwrap();
        assert!(start.elapsed() < Duration::from_millis(100));
        drop(wait);

        assert_eq!(trigger.last_block().block_number, 1);
    }

    #[tokio::test]
    async fn test_replacement_pins_entrypoint() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        let filter_id = Some("filter-a".to_string());

        // Set up trigger to return block info (only need last_block for send_bundle)
        mock_trigger.expect_last_block().return_const(new_head(0));

        mock_tracker.expect_get_state().returning(|| {
            Ok(TrackerState {
                nonce: 1,
                balance: U256::ZERO,
                required_fees: None,
            })
        });
        mock_tracker
            .expect_num_pending_transactions()
            .return_const(0_usize);

        let pinned_entry_point = ENTRY_POINT_ADDRESS_V0_6;
        let other_entry_point = ENTRY_POINT_ADDRESS_V0_7;
        let expected_filter = filter_id.clone();

        // The pinned EP is queried once for the replacement attempt (via assign_work_for_entrypoint).
        // The other EP is never queried since the builder is pinned.
        mock_pool
            .expect_get_ops_summaries()
            .withf(move |entry_point, _, _, filter| {
                *entry_point == pinned_entry_point
                    && filter.as_deref() == expected_filter.as_deref()
            })
            .times(1)
            .returning(move |_, _, _, _| {
                Ok(vec![pool_op_summary(pinned_entry_point, Address::ZERO)])
            });
        mock_pool
            .expect_get_ops_summaries()
            .withf(move |entry_point, _, _, _| *entry_point == other_entry_point)
            .times(0);

        mock_pool
            .expect_get_ops_by_hashes()
            .times(1)
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        mock_make_bundle(&mut mock_proposer_t, 1, vec![]);

        let mut proposers = HashMap::new();
        proposers.insert(
            (pinned_entry_point, filter_id.clone()),
            Box::new(mock_proposer_t) as Box<dyn BundleProposerT>,
        );

        let entrypoints = vec![
            EntrypointInfo {
                address: pinned_entry_point,
                filter_id: filter_id.clone(),
            },
            EntrypointInfo {
                address: other_entry_point,
                filter_id: None,
            },
        ];

        let mut sender = new_sender_with_entrypoints(mock_pool, entrypoints, proposers);

        // Pre-establish pin by confirming sender locks in the assigner.
        // This simulates a prior successful bundle on the pinned EP.
        sender.assigner.test_establish_pin(
            Address::default(), // matches sender_eoa
            &[Address::ZERO],
            (pinned_entry_point, filter_id),
        );

        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);

        let result = sender.send_bundle(&mut state, 1).await.unwrap();
        assert!(matches!(
            result,
            SendBundleAttemptResult::NoOperationsAfterSimulation
        ));
    }

    #[tokio::test]
    async fn test_no_ops_unpins_entrypoint_and_next_attempt_can_select_other() {
        let mut mock_pool = MockPool::new();
        let mut mock_trigger = MockTrigger::new();
        let mut mock_tracker = MockTransactionTracker::new();

        let pinned_entry_point = ENTRY_POINT_ADDRESS_V0_6;
        let other_entry_point = ENTRY_POINT_ADDRESS_V0_7;
        let filter_id = Some("filter-a".to_string());

        mock_trigger.expect_last_block().return_const(new_head(0));

        mock_tracker.expect_get_state().times(2).returning(|| {
            Ok(TrackerState {
                nonce: 1,
                balance: U256::ZERO,
                required_fees: None,
            })
        });

        let expected_filter = filter_id.clone();
        // Pinned EP queried once (for the pinned attempt), then again for the fresh attempt
        // along with the other EP.
        mock_pool
            .expect_get_ops_summaries()
            .withf(move |entry_point, _, _, filter| {
                *entry_point == pinned_entry_point
                    && filter.as_deref() == expected_filter.as_deref()
            })
            .times(2)
            .returning(move |_, _, _, _| {
                Ok(vec![pool_op_summary(pinned_entry_point, Address::ZERO)])
            });
        mock_pool
            .expect_get_ops_summaries()
            .withf(move |entry_point, _, _, filter| {
                *entry_point == other_entry_point && filter.is_none()
            })
            .times(1)
            .returning(move |_, _, _, _| {
                Ok(vec![PoolOperationSummary {
                    hash: B256::from([1; 32]),
                    ..pool_op_summary(other_entry_point, Address::from([1; 20]))
                }])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .times(2)
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        let mut pinned_proposer = MockBundleProposerT::new();
        mock_make_bundle(&mut pinned_proposer, 1, vec![]);

        let mut other_proposer = MockBundleProposerT::new();
        mock_make_bundle(&mut other_proposer, 1, vec![]);

        let mut proposers: HashMap<ProposerKey, Box<dyn BundleProposerT>> = HashMap::new();
        proposers.insert(
            (pinned_entry_point, filter_id.clone()),
            Box::new(pinned_proposer),
        );
        proposers.insert((other_entry_point, None), Box::new(other_proposer));

        let entrypoints = vec![
            EntrypointInfo {
                address: pinned_entry_point,
                filter_id: filter_id.clone(),
            },
            EntrypointInfo {
                address: other_entry_point,
                filter_id: None,
            },
        ];

        let mut sender = new_sender_with_entrypoints(mock_pool, entrypoints, proposers);

        // Pre-establish pin in the assigner (simulates prior successful bundle)
        sender.assigner.test_establish_pin(
            Address::default(),
            &[Address::ZERO],
            (pinned_entry_point, filter_id),
        );

        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);

        // First attempt: pinned, produces empty bundle after make_bundle.
        // Route through handle_building_state so release_all clears the pin.
        sender
            .handle_building_state(
                &mut state,
                BuildingState {
                    wait_for_trigger: false,
                    fee_increase_count: 0,
                    underpriced_info: None,
                },
            )
            .await
            .unwrap();
        // Pin should be cleared by release_all
        assert_eq!(sender.assigner.pinned_proposer(Address::default()), None);

        // Second attempt: no longer pinned, can select the other entrypoint.
        let second = sender.send_bundle(&mut state, 0).await.unwrap();
        assert!(matches!(
            second,
            SendBundleAttemptResult::NoOperationsAfterSimulation
        ));
    }

    #[tokio::test]
    async fn test_wait_for_mine_success() {
        let Mocks {
            mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        add_trigger_wait_for_block_last_block(&mut mock_trigger, &mut seq, 1);

        let mined = new_head_mined(2);
        let mined_clone = mined.clone();

        mock_trigger
            .expect_wait_for_block()
            .once()
            .in_sequence(&mut seq)
            .returning(move || {
                Box::pin({
                    let mined = mined_clone.clone();
                    async move { Ok(mined) }
                })
            });
        mock_trigger
            .expect_last_block()
            .once()
            .in_sequence(&mut seq)
            .return_const(mined);

        mock_tracker.expect_address().return_const(Address::ZERO);

        mock_tracker.expect_process_update().once().returning(|_| {
            Box::pin(async {
                Ok(Some(TrackerUpdate::Mined {
                    block_number: 2,
                    nonce: 0,
                    gas_limit: None,
                    gas_used: None,
                    gas_price: None,
                    tx_hash: B256::ZERO,
                    attempt_number: 0,
                    is_success: true,
                    user_op_events: vec![],
                }))
            })
        });

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Pending(PendingState {
                until: 3,
                fee_increase_count: 0,
            }),
        );

        // first step has no update
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
        assert!(matches!(
            state.inner,
            InnerState::Pending(PendingState { until: 3, .. })
        ));

        // second step is mined and moves back to building
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
        assert!(matches!(
            state.inner,
            InnerState::Building(BuildingState {
                wait_for_trigger: false, // don't wait for trigger in auto mode
                fee_increase_count: 0,
                underpriced_info: None,
            })
        ));
    }

    #[tokio::test]
    async fn test_wait_for_mine_timed_out() {
        let Mocks {
            mock_proposer_t,
            mock_tracker,
            mut mock_trigger,
            mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        for i in 1..=3 {
            add_trigger_wait_for_block_last_block(&mut mock_trigger, &mut seq, i);
        }

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Pending(PendingState {
                until: 3,
                fee_increase_count: 0,
            }),
        );

        // first and second step has no update
        for _ in 0..2 {
            let update = state.wait_for_trigger().await.unwrap();
            sender.step_after_trigger(&mut state, update).await.unwrap();
            assert!(matches!(
                state.inner,
                InnerState::Pending(PendingState { until: 3, .. })
            ));
        }

        // third step times out and moves back to building with a fee increase
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
        assert!(matches!(
            state.inner,
            InnerState::Building(BuildingState {
                wait_for_trigger: false,
                fee_increase_count: 1,
                underpriced_info: None,
            })
        ));
    }

    #[tokio::test]
    async fn test_transition_to_cancel() {
        let Mocks {
            mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        add_trigger_no_update_last_block(&mut mock_trigger, &mut seq, 3);

        mock_tracker.expect_get_state().returning(|| {
            Ok(TrackerState {
                nonce: 0,
                balance: U256::ZERO,
                required_fees: Some(GasFees {
                    max_fee_per_gas: 100,
                    max_priority_fee_per_gas: 50,
                }),
            })
        });
        mock_tracker.expect_address().return_const(Address::ZERO);
        mock_tracker
            .expect_num_pending_transactions()
            .return_const(0_usize);

        mock_pool
            .expect_get_ops_summaries()
            .times(1)
            .returning(|_, _, _, _| {
                Ok(vec![PoolOperationSummary {
                    max_fee_per_gas: 10,
                    max_priority_fee_per_gas: 2,
                    ..pool_op_summary(ENTRY_POINT_ADDRESS_V0_6, Address::ZERO)
                }])
            });
        mock_pool.expect_get_ops_by_hashes().times(0);

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        // start in underpriced meta-state
        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Building(BuildingState {
                wait_for_trigger: true,
                fee_increase_count: 0,
                underpriced_info: Some(UnderpricedInfo {
                    since_block: 0,
                    rounds: 1,
                }),
            }),
        );

        // step state, block number should trigger move to cancellation
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
        assert!(matches!(
            state.inner,
            InnerState::Cancelling(CancellingState {
                fee_increase_count: 0,
            })
        ));
    }

    #[tokio::test]
    async fn test_send_cancel() {
        let Mocks {
            mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mock_pool,
        } = new_mocks();

        mock_tracker.expect_get_state().returning(|| {
            Ok(TrackerState {
                nonce: 0,
                balance: U256::ZERO,
                required_fees: None,
            })
        });

        mock_tracker
            .expect_cancel_transaction()
            .once()
            .returning(|_| Box::pin(async { Ok(Some(B256::ZERO)) }));

        mock_trigger.expect_last_block().return_const(new_head(0));

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Cancelling(CancellingState {
                fee_increase_count: 0,
            }),
        );

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        // Establish pin for metrics (cancellation doesn't need it functionally)
        sender.assigner.test_establish_pin(
            Address::default(),
            &[Address::ZERO],
            (ENTRY_POINT_ADDRESS_V0_6, None),
        );

        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
        assert!(matches!(
            state.inner,
            InnerState::CancelPending(CancelPendingState {
                until: 3,
                fee_increase_count: 0,
            })
        ));
    }

    #[tokio::test]
    async fn test_send_cancel_uses_sender_fee_estimator() {
        let Mocks {
            mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mock_pool,
        } = new_mocks();

        mock_tracker.expect_get_state().returning(|| {
            Ok(TrackerState {
                nonce: 0,
                balance: U256::ZERO,
                required_fees: None,
            })
        });

        mock_tracker
            .expect_cancel_transaction()
            .once()
            .returning(|_| Box::pin(async { Ok(Some(B256::ZERO)) }));

        mock_trigger.expect_last_block().return_const(new_head(0));

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Cancelling(CancellingState {
                fee_increase_count: 0,
            }),
        );

        let mut sender = new_sender(mock_proposer_t, mock_pool);
        // No pin established — cancellation still works (uses pinned_proposer for metrics only)
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();

        assert!(matches!(
            state.inner,
            InnerState::CancelPending(CancelPendingState {
                until: 3,
                fee_increase_count: 0,
            })
        ));
    }

    #[tokio::test]
    async fn test_send_bundle_unknown_proposer_releases_assignments() {
        let mut mock_pool = MockPool::new();
        let mut mock_trigger = MockTrigger::new();
        let mut mock_tracker = MockTransactionTracker::new();

        mock_trigger.expect_last_block().return_const(new_head(0));

        mock_tracker.expect_get_state().times(1).returning(|| {
            Ok(TrackerState {
                nonce: 1,
                balance: U256::ZERO,
                required_fees: None,
            })
        });

        mock_pool
            .expect_get_ops_summaries()
            .times(2)
            .returning(|_, _, _, _| {
                Ok(vec![pool_op_summary(
                    ENTRY_POINT_ADDRESS_V0_6,
                    Address::from([9; 20]),
                )])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .times(2)
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        let entrypoints = vec![EntrypointInfo {
            address: ENTRY_POINT_ADDRESS_V0_6,
            filter_id: None,
        }];
        let proposers: HashMap<ProposerKey, Box<dyn BundleProposerT>> = HashMap::new();

        let mut sender = new_sender_with_entrypoints(mock_pool, entrypoints, proposers);

        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);
        let err = sender
            .send_bundle(&mut state, 0)
            .await
            .expect_err("should fail");
        assert!(
            err.to_string().contains("Unknown entrypoint config"),
            "unexpected error: {err:#}"
        );

        // If assignment cleanup ran on error, another builder can immediately claim the same sender.
        let next_assignment = sender
            .assigner
            .assign_work(
                sender.entry_point,
                Address::from([0xAA; 20]),
                u64::MAX,
                GasFees::default(),
            )
            .await
            .unwrap();
        assert!(
            matches!(next_assignment, AssignmentResult::Assigned(_)),
            "assignment lock should be released after proposer lookup error"
        );
    }

    /// A sender in the `entry_point` worker group whose assigner serves only v0.6, for the
    /// entry point check tests.
    fn v06_sender(
        mock_proposer: MockBundleProposerT,
        entry_point: Option<EntryPointVersion>,
    ) -> BundleSenderImpl<MockTransactionTracker, Arc<MockPool>> {
        let mut mock_pool = MockPool::new();
        mock_pool
            .expect_get_ops_summaries()
            .returning(|_, _, _, _| {
                Ok(vec![pool_op_summary(
                    ENTRY_POINT_ADDRESS_V0_6,
                    Address::from([9; 20]),
                )])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        let entrypoints = vec![EntrypointInfo {
            address: ENTRY_POINT_ADDRESS_V0_6,
            filter_id: None,
        }];
        let mut proposers: HashMap<ProposerKey, Box<dyn BundleProposerT>> = HashMap::new();
        proposers.insert((ENTRY_POINT_ADDRESS_V0_6, None), Box::new(mock_proposer));

        new_sender_with_group(mock_pool, entry_point, entrypoints, proposers)
    }

    fn tracker_with_state() -> MockTransactionTracker {
        let mut mock_tracker = MockTransactionTracker::new();
        mock_tracker.expect_get_state().returning(|| {
            Ok(TrackerState {
                nonce: 1,
                balance: U256::ZERO,
                required_fees: None,
            })
        });
        mock_tracker
    }

    #[tokio::test]
    async fn test_builder_refuses_work_for_another_entry_point() {
        let mut mock_trigger = MockTrigger::new();
        mock_trigger.expect_last_block().return_const(new_head(0));
        // No make_bundle or ensure_entry_point expectations: calling either would panic.
        let mut sender = v06_sender(MockBundleProposerT::new(), Some(EntryPointVersion::V0_7));

        let mut state = SenderMachineState::new(mock_trigger, tracker_with_state());
        let err = sender
            .send_bundle(&mut state, 0)
            .await
            .expect_err("should refuse work for another entry point");
        assert!(
            err.to_string().contains("was assigned work for"),
            "unexpected error: {err:#}"
        );

        // The assignment was released, so another builder can take the same sender.
        let next_assignment = sender
            .assigner
            .assign_work(
                sender.entry_point,
                Address::from([0xAA; 20]),
                u64::MAX,
                GasFees::default(),
            )
            .await
            .unwrap();
        assert!(matches!(next_assignment, AssignmentResult::Assigned(_)));
    }

    #[tokio::test]
    async fn test_builder_refuses_signer_of_another_entry_point() {
        let mut mock_trigger = MockTrigger::new();
        mock_trigger.expect_last_block().return_const(new_head(0));
        let mut mock_tracker = tracker_with_state();
        mock_tracker
            .expect_ensure_entry_point()
            .times(1)
            .returning(|_| Err(anyhow::anyhow!("signer belongs to entry point v0.7")));
        let mut sender = v06_sender(MockBundleProposerT::new(), Some(EntryPointVersion::V0_6));

        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);
        let err = sender
            .send_bundle(&mut state, 0)
            .await
            .expect_err("should refuse a signer of another entry point");
        assert!(
            err.to_string().contains("v0.7"),
            "unexpected error: {err:#}"
        );
    }

    #[tokio::test]
    async fn test_builder_with_matching_entry_point_builds() {
        let mut mock_trigger = MockTrigger::new();
        mock_trigger.expect_last_block().return_const(new_head(0));
        let mut mock_tracker = tracker_with_state();
        mock_tracker
            .expect_ensure_entry_point()
            .withf(|ep| *ep == EntryPointVersion::V0_6)
            .times(1)
            .returning(|_| Ok(()));
        let mut mock_proposer = MockBundleProposerT::new();
        mock_proposer.expect_make_bundle().times(1).returning(|_| {
            Box::pin(async { Err(BundleProposerError::NoOperationsAfterFeeFilter) })
        });
        let mut sender = v06_sender(mock_proposer, Some(EntryPointVersion::V0_6));

        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);
        let result = sender.send_bundle(&mut state, 0).await.unwrap();
        assert!(matches!(
            result,
            SendBundleAttemptResult::NoOperationsAfterFeeFilter
        ));
    }

    /// The node rejected a bundle's simulation because the sender cannot pay for its gas (a
    /// reservoir-mode bundle's simulation pays the bundle's fees): handled as the transaction's
    /// submission would be.
    #[tokio::test]
    async fn test_bundle_simulation_insufficient_funds() {
        let mut mock_trigger = MockTrigger::new();
        mock_trigger.expect_last_block().return_const(new_head(0));
        let mut mock_proposer = MockBundleProposerT::new();
        mock_proposer
            .expect_make_bundle()
            .times(1)
            .returning(|_| Box::pin(async { Err(BundleProposerError::InsufficientFunds) }));
        let mut sender = v06_sender(mock_proposer, None);

        let mut state = SenderMachineState::new(mock_trigger, tracker_with_state());
        let result = sender.send_bundle(&mut state, 0).await.unwrap();
        assert!(
            matches!(result, SendBundleAttemptResult::InsufficientFunds),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn test_legacy_builder_skips_entry_point_check() {
        let mut mock_trigger = MockTrigger::new();
        mock_trigger.expect_last_block().return_const(new_head(0));
        // No ensure_entry_point expectation: the legacy builder must not call it.
        let mut mock_proposer = MockBundleProposerT::new();
        mock_proposer.expect_make_bundle().times(1).returning(|_| {
            Box::pin(async { Err(BundleProposerError::NoOperationsAfterFeeFilter) })
        });
        let mut sender = v06_sender(mock_proposer, None);

        let mut state = SenderMachineState::new(mock_trigger, tracker_with_state());
        sender.send_bundle(&mut state, 0).await.unwrap();
    }

    #[tokio::test]
    async fn test_no_ops_after_fee_filter_with_pending_keeps_confirmed_locks() {
        let mut mock_pool = MockPool::new();
        let mut mock_trigger = MockTrigger::new();
        let mut mock_tracker = MockTransactionTracker::new();

        let sender = Address::ZERO;

        mock_trigger.expect_last_block().return_const(new_head(0));

        mock_tracker.expect_get_state().times(1).returning(|| {
            Ok(TrackerState {
                nonce: 1,
                balance: U256::ZERO,
                required_fees: Some(GasFees {
                    max_fee_per_gas: 100,
                    max_priority_fee_per_gas: 50,
                }),
            })
        });

        mock_pool
            .expect_get_ops_summaries()
            .times(3)
            .returning(move |_, _, _, _| {
                Ok(vec![pool_op_summary(ENTRY_POINT_ADDRESS_V0_6, sender)])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .times(1)
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        let mut sender_impl = new_sender(MockBundleProposerT::new(), mock_pool);

        // Pre-lock and confirm sender to simulate an existing in-flight bundle.
        let initial_assignment = match sender_impl
            .assigner
            .assign_work(
                sender_impl.entry_point,
                sender,
                u64::MAX,
                GasFees::default(),
            )
            .await
            .unwrap()
        {
            AssignmentResult::Assigned(assignment) => assignment,
            other => panic!("initial assignment should exist, got {other:?}"),
        };
        assert_eq!(initial_assignment.operations.len(), 1);
        sender_impl
            .assigner
            .confirm_senders_drop_unused(sender, &[sender])
            .unwrap();

        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);
        let result = sender_impl.send_bundle(&mut state, 0).await.unwrap();
        assert!(matches!(
            result,
            SendBundleAttemptResult::NoOperationsAfterFeeFilter
        ));

        // Confirmed sender lock should remain while pending tx exists.
        let reassignment = sender_impl
            .assigner
            .assign_work(
                sender_impl.entry_point,
                Address::from([0xAA; 20]),
                u64::MAX,
                GasFees::default(),
            )
            .await
            .unwrap();
        assert!(
            matches!(reassignment, AssignmentResult::NoOperations),
            "confirmed lock should be preserved during pending tx"
        );
    }

    // Regression test: a Building-state step that receives a tracker update must NOT release
    // sender locks while a transaction is still in-flight. Releasing a confirmed lock for an
    // op whose tx is submitted-but-not-yet-mined (and therefore still in the pool) lets another
    // builder re-bundle and re-submit it, causing a duplicate on-chain submission (AA25).
    #[tokio::test]
    async fn test_building_step_with_pending_tx_keeps_confirmed_locks() {
        let mut mock_pool = MockPool::new();
        let mut mock_trigger = MockTrigger::new();
        let mut mock_tracker = MockTransactionTracker::new();

        let sender = Address::ZERO;

        // last_block is read for block_number()/block_hash() during the building step.
        mock_trigger.expect_last_block().return_const(new_head(0));

        // A transaction is still in-flight (e.g. a replacement awaiting mine), so the
        // Building-arm release in `step_after_trigger` must NOT drop the confirmed lock.
        mock_tracker
            .expect_num_pending_transactions()
            .return_const(1_usize);
        // send_bundle reads tracker state; required_fees forces the pool op to be fee-filtered
        // so send_bundle returns NoOperationsAfterFeeFilter (a guarded path that also keeps the
        // confirmed lock) — isolating the Building-arm release decision under test.
        mock_tracker.expect_get_state().returning(|| {
            Ok(TrackerState {
                nonce: 1,
                balance: U256::ZERO,
                required_fees: Some(GasFees {
                    max_fee_per_gas: 100,
                    max_priority_fee_per_gas: 50,
                }),
            })
        });

        mock_pool
            .expect_get_ops_summaries()
            .returning(move |_, _, _, _| {
                Ok(vec![pool_op_summary(ENTRY_POINT_ADDRESS_V0_6, sender)])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        let mut sender_impl = new_sender(MockBundleProposerT::new(), mock_pool);

        // Pre-lock and confirm the sender to simulate an existing in-flight bundle.
        match sender_impl
            .assigner
            .assign_work(
                sender_impl.entry_point,
                sender,
                u64::MAX,
                GasFees::default(),
            )
            .await
            .unwrap()
        {
            AssignmentResult::Assigned(assignment) => assert_eq!(assignment.operations.len(), 1),
            other => panic!("initial assignment should exist, got {other:?}"),
        };
        sender_impl
            .assigner
            .confirm_senders_drop_unused(sender, &[sender])
            .unwrap();

        // Drive a Building step that receives a tracker update while a tx is in-flight.
        // `SenderMachineState::new` starts in Building { wait_for_trigger: true }.
        let mut state = SenderMachineState::new(mock_trigger, mock_tracker);
        let update = Some(TrackerUpdate::Mined {
            block_number: 1,
            nonce: 0,
            gas_limit: None,
            gas_used: None,
            gas_price: None,
            tx_hash: B256::ZERO,
            attempt_number: 0,
            is_success: true,
            user_op_events: vec![],
        });
        sender_impl
            .step_after_trigger(&mut state, update)
            .await
            .unwrap();

        // The confirmed lock must survive: another builder cannot claim the in-flight sender.
        let reassignment = sender_impl
            .assigner
            .assign_work(
                sender_impl.entry_point,
                Address::from([0xAA; 20]),
                u64::MAX,
                GasFees::default(),
            )
            .await
            .unwrap();
        assert!(
            matches!(reassignment, AssignmentResult::NoOperations),
            "confirmed lock must be preserved while a transaction is in-flight, got {reassignment:?}"
        );
    }

    #[tokio::test]
    async fn test_resubmit_cancel() {
        let Mocks {
            mock_proposer_t,
            mock_tracker,
            mut mock_trigger,
            mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        for i in 1..=3 {
            add_trigger_wait_for_block_last_block(&mut mock_trigger, &mut seq, i);
        }

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::CancelPending(CancelPendingState {
                until: 3,
                fee_increase_count: 0,
            }),
        );

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        for _ in 0..2 {
            let update = state.wait_for_trigger().await.unwrap();
            sender.step_after_trigger(&mut state, update).await.unwrap();
            assert!(matches!(
                state.inner,
                InnerState::CancelPending(CancelPendingState {
                    until: 3,
                    fee_increase_count: 0,
                })
            ));
        }

        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
        assert!(matches!(
            state.inner,
            InnerState::Cancelling(CancellingState {
                fee_increase_count: 1,
            })
        ));
    }

    #[tokio::test]
    async fn test_condition_not_met() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        add_trigger_no_update_last_block(&mut mock_trigger, &mut seq, 1);

        setup_tracker_default(&mut mock_tracker);

        mock_pool
            .expect_get_ops_summaries()
            .times(1)
            .returning(|_, _, _, _| {
                Ok(vec![pool_op_summary(
                    ENTRY_POINT_ADDRESS_V0_6,
                    Address::ZERO,
                )])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .times(1)
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        mock_make_bundle(&mut mock_proposer_t, 1, vec![(Address::ZERO, B256::ZERO)]);

        // should send the bundle txn, returns condition not met
        mock_tracker.expect_send_transaction().returning(|_, _, _| {
            Box::pin(async {
                Err(TransactionTrackerError::Sender(
                    TxSenderError::ConditionNotMet,
                ))
            })
        });

        // neutral errors are not evidence: no outcome is reported
        mock_pool.expect_report_bundle_outcome().times(0);

        // Sender will set condition_not_met flag and pass it to next make_bundle call
        // (tested implicitly via state transition to Building with retry)

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Building(BuildingState {
                wait_for_trigger: true,
                fee_increase_count: 0,
                underpriced_info: None,
            }),
        );

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();

        // end back in the building state without waiting for trigger
        assert!(matches!(
            state.inner,
            InnerState::Building(BuildingState {
                wait_for_trigger: false,
                fee_increase_count: 0,
                underpriced_info: None,
            })
        ));
    }

    #[test]
    fn test_bundle_error_clears_condition_not_met() {
        let mut state = SenderMachineState::new(MockTrigger::new(), MockTransactionTracker::new());
        state.condition_not_met = true;
        state.bundle_error(anyhow::anyhow!("boom"));
        assert!(!state.condition_not_met);
    }

    #[test]
    fn test_simulation_underpriced_keeps_condition_not_met() {
        let mut state = SenderMachineState::new(MockTrigger::new(), MockTransactionTracker::new());
        state.condition_not_met = true;
        state.update(InnerState::Building(BuildingState {
            wait_for_trigger: false,
            fee_increase_count: 2,
            underpriced_info: None,
        }));

        state.simulation_underpriced();

        // The validation call bails out before conditions are re-checked, so the flag
        // must survive for the next attempt.
        assert!(state.condition_not_met);
        match state.inner {
            InnerState::Building(s) => {
                assert!(s.wait_for_trigger);
                // Nothing was submitted, so there is no replacement to bump.
                assert_eq!(s.fee_increase_count, 2);
            }
            _ => panic!("expected building state"),
        }
    }

    #[tokio::test]
    async fn test_revert_remove() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        add_trigger_wait_for_block_last_block(&mut mock_trigger, &mut seq, 1);

        let mined = new_head_mined(2);
        let mined_clone = mined.clone();

        mock_trigger
            .expect_wait_for_block()
            .once()
            .in_sequence(&mut seq)
            .returning(move || {
                Box::pin({
                    let mined = mined_clone.clone();
                    async move { Ok(mined) }
                })
            });
        mock_trigger
            .expect_last_block()
            .once()
            .in_sequence(&mut seq)
            .return_const(mined);

        mock_tracker.expect_address().return_const(Address::ZERO);

        mock_tracker.expect_process_update().once().returning(|_| {
            Box::pin(async {
                Ok(Some(TrackerUpdate::Mined {
                    block_number: 2,
                    nonce: 0,
                    gas_limit: None,
                    gas_used: None,
                    gas_price: None,
                    tx_hash: B256::ZERO,
                    attempt_number: 0,
                    is_success: false, // revert
                    user_op_events: vec![],
                }))
            })
        });

        // Mock the proposer's process_revert to return empty (no ops to remove)
        mock_proposer_t
            .expect_process_revert()
            .returning(|_| Box::pin(async { Ok(RevertOutcome::default()) }));

        mock_pool.expect_remove_ops().returning(|_, _| Ok(()));

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        // Establish pin so process_revert can find the proposer
        sender.assigner.test_establish_pin(
            Address::default(),
            &[Address::ZERO],
            (ENTRY_POINT_ADDRESS_V0_6, None),
        );

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Pending(PendingState {
                until: 3,
                fee_increase_count: 0,
            }),
        );

        // first step has no update
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
        assert!(matches!(
            state.inner,
            InnerState::Pending(PendingState { until: 3, .. })
        ));

        // second step is mined, revert processed, and moves back to building
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
        assert!(matches!(
            state.inner,
            InnerState::Building(BuildingState {
                wait_for_trigger: false, // don't wait for trigger in auto mode
                fee_increase_count: 0,
                underpriced_info: None,
            })
        ));
    }

    async fn run_send_error_reports_outcome(
        error: TxSenderError,
        outcome: BundleOutcome,
        provider_event_active: bool,
    ) {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        add_trigger_no_update_last_block(&mut mock_trigger, &mut seq, 1);

        setup_tracker_default(&mut mock_tracker);
        mock_tracker.expect_reset().returning(|| Box::pin(async {}));

        mock_pool
            .expect_get_ops_summaries()
            .times(1)
            .returning(|_, _, _, _| {
                Ok(vec![pool_op_summary(
                    ENTRY_POINT_ADDRESS_V0_6,
                    Address::ZERO,
                )])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .times(1)
            .returning(|_, _| Ok(vec![demo_pool_op()]));
        mock_pool
            .expect_report_bundle_outcome()
            .withf(move |_, ops, reported, event_active| {
                ops == &[B256::ZERO]
                    && *reported == outcome
                    && *event_active == provider_event_active
            })
            .times(1)
            .returning(|_, _, _, _| Ok(()));

        mock_make_bundle(&mut mock_proposer_t, 1, vec![(Address::ZERO, B256::ZERO)]);

        let error = std::sync::Mutex::new(Some(error));
        mock_tracker
            .expect_send_transaction()
            .returning(move |_, _, _| {
                let error = error.lock().unwrap().take().unwrap();
                Box::pin(async move { Err(TransactionTrackerError::Sender(error)) })
            });

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Building(BuildingState {
                wait_for_trigger: true,
                fee_increase_count: 0,
                underpriced_info: None,
            }),
        );

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        let observations_before = if provider_event_active {
            // Saturate the signal's window with failures to activate an event.
            for _ in 0..10 {
                sender.provider_event_signal.record_failure();
            }
            assert!(sender.provider_event_signal.is_active());
            10
        } else {
            0
        };

        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();

        // Only non-terminal failures are recorded in the provider-health
        // window; terminal errors are excluded.
        let expected_observations = if outcome == BundleOutcome::NonTerminalFailure {
            observations_before + 1
        } else {
            observations_before
        };
        assert_eq!(
            sender.provider_event_signal.observations(),
            expected_observations
        );
    }

    #[tokio::test]
    async fn test_terminal_error_reports_terminal_failure() {
        run_send_error_reports_outcome(
            TxSenderError::TerminalRpcError {
                code: -32000,
                message: "internal error".to_string(),
            },
            BundleOutcome::TerminalFailure,
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn test_non_terminal_error_reports_non_terminal_failure() {
        run_send_error_reports_outcome(
            TxSenderError::SenderUnavailable(anyhow::anyhow!("provider outage")),
            BundleOutcome::NonTerminalFailure,
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn test_non_terminal_error_during_provider_event() {
        run_send_error_reports_outcome(
            TxSenderError::SenderUnavailable(anyhow::anyhow!("provider outage")),
            BundleOutcome::NonTerminalFailure,
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn test_rate_limit_is_not_poison_evidence() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        add_trigger_no_update_last_block(&mut mock_trigger, &mut seq, 1);

        setup_tracker_default(&mut mock_tracker);
        mock_tracker.expect_reset().returning(|| Box::pin(async {}));

        mock_pool
            .expect_get_ops_summaries()
            .times(1)
            .returning(|_, _, _, _| {
                Ok(vec![pool_op_summary(
                    ENTRY_POINT_ADDRESS_V0_6,
                    Address::ZERO,
                )])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .times(1)
            .returning(|_, _| Ok(vec![demo_pool_op()]));
        // The bundle was never judged, so nothing about it is reported to the
        // pool: no failure counted, no suspect created, no isolation.
        mock_pool.expect_report_bundle_outcome().never();

        mock_make_bundle(&mut mock_proposer_t, 1, vec![(Address::ZERO, B256::ZERO)]);

        mock_tracker
            .expect_send_transaction()
            .returning(move |_, _, _| {
                Box::pin(async move {
                    Err(TransactionTrackerError::Sender(TxSenderError::RateLimited(
                        anyhow::anyhow!("HTTP error 429 with body: Too Many Requests"),
                    )))
                })
            });

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Building(BuildingState {
                wait_for_trigger: true,
                fee_increase_count: 0,
                underpriced_info: None,
            }),
        );

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();

        // Nor is it evidence about the provider's health.
        assert_eq!(sender.provider_event_signal.observations(), 0);
        assert!(!sender.provider_event_signal.is_active());

        // The backoff is the only thing the next attempt waits on: fee state is
        // untouched and the trigger wait is not re-armed.
        assert!(matches!(
            state.inner,
            InnerState::Building(BuildingState {
                wait_for_trigger: false,
                fee_increase_count: 0,
                underpriced_info: None,
            })
        ));
        assert_eq!(sender.rate_limit_backoff.consecutive, 1);
        assert!(sender.rate_limit_backoff.retry_after.is_some());
    }

    #[tokio::test]
    async fn test_rate_limit_keeps_locks_while_txn_pending() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        add_trigger_no_update_last_block(&mut mock_trigger, &mut seq, 1);

        mock_tracker.expect_get_state().returning(|| {
            Ok(TrackerState {
                nonce: 0,
                balance: U256::ZERO,
                required_fees: None,
            })
        });
        mock_tracker.expect_address().return_const(Address::ZERO);
        // A replacement attempt: an earlier bundle is still in flight.
        mock_tracker
            .expect_num_pending_transactions()
            .return_const(1_usize);
        mock_tracker.expect_reset().returning(|| Box::pin(async {}));

        mock_pool
            .expect_get_ops_summaries()
            .returning(|_, _, _, _| {
                Ok(vec![pool_op_summary(
                    ENTRY_POINT_ADDRESS_V0_6,
                    Address::ZERO,
                )])
            });
        mock_pool
            .expect_get_ops_by_hashes()
            .returning(|_, _| Ok(vec![demo_pool_op()]));

        mock_make_bundle(&mut mock_proposer_t, 1, vec![(Address::ZERO, B256::ZERO)]);

        mock_tracker
            .expect_send_transaction()
            .returning(move |_, _, _| {
                Box::pin(async move {
                    Err(TransactionTrackerError::Sender(TxSenderError::RateLimited(
                        anyhow::anyhow!("HTTP error 429 with body: Too Many Requests"),
                    )))
                })
            });

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        // Simulate the prior successful send that put the in-flight transaction
        // on chain: its sender is confirmed to this builder.
        sender.assigner.test_establish_pin(
            Address::ZERO,
            &[Address::ZERO],
            (ENTRY_POINT_ADDRESS_V0_6, None),
        );

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Building(BuildingState {
                wait_for_trigger: true,
                fee_increase_count: 1,
                underpriced_info: None,
            }),
        );

        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();

        // Survives both drop paths: `confirm_senders_drop_unused` skips confirmed
        // locks, and `release_all` is gated on no pending transaction.
        assert!(
            sender
                .assigner
                .test_holds_confirmed_lock(Address::ZERO, Address::ZERO)
        );
    }

    #[test]
    fn test_rate_limit_backoff_escalates_and_caps() {
        // The shipped defaults.
        let initial = Duration::from_millis(100);
        let max = Duration::from_millis(2000);
        let mut backoff = RateLimitBackoff::default();

        // Doubling from `initial`, with +/-20% jitter so that builders sharing a
        // route do not retry in lockstep.
        for expected_base in [100, 200, 400, 800, 1600] {
            let delay = backoff.record(initial, max);
            let base = Duration::from_millis(expected_base);
            assert!(
                delay >= base.mul_f64(0.8) && delay <= base.mul_f64(1.2),
                "delay {delay:?} outside jitter range of {base:?}"
            );
        }

        // 3200ms would exceed the cap, and jitter must not push it back over.
        for _ in 0..4 {
            let delay = backoff.record(initial, max);
            assert!(delay >= max.mul_f64(0.8) && delay <= max, "delay {delay:?}");
        }
    }

    #[test]
    fn test_only_judged_attempts_end_the_backoff() {
        // Outcomes the node produced: the endpoint is taking our requests.
        for result in [
            SendBundleAttemptResult::Success(Arc::new(vec![])),
            SendBundleAttemptResult::Underpriced,
            SendBundleAttemptResult::ConditionNotMet,
            SendBundleAttemptResult::NonceTooLow,
        ] {
            assert!(result.endpoint_judged_transaction());
        }

        // Nothing was submitted, so nothing was learned about the endpoint. The
        // validation call can go to a different provider than the submission
        // endpoint, so its rejection must not clear a submission backoff.
        for result in [
            SendBundleAttemptResult::RateLimited,
            SendBundleAttemptResult::SimulationUnderpriced,
            SendBundleAttemptResult::NoOperationsInitially,
            SendBundleAttemptResult::NoOperationsAfterFeeFilter,
            SendBundleAttemptResult::NoOperationsAfterSimulation,
        ] {
            assert!(!result.endpoint_judged_transaction());
        }
    }

    #[test]
    fn test_rate_limit_backoff_cleared_after_accepted_attempt() {
        let initial = Duration::from_millis(100);
        let max = Duration::from_millis(2000);
        let mut backoff = RateLimitBackoff::default();

        backoff.record(initial, max);
        backoff.record(initial, max);
        assert_eq!(backoff.consecutive, 2);

        backoff.clear();

        assert_eq!(backoff.consecutive, 0);
        assert!(backoff.retry_after.is_none());
        // Escalation restarts from `initial` rather than resuming mid-ladder.
        let delay = backoff.record(initial, max);
        assert!(delay <= initial.mul_f64(1.2), "delay {delay:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limit_backoff_waits_before_next_attempt() {
        let mut backoff = RateLimitBackoff::default();
        let delay = backoff.record(Duration::from_secs(5), Duration::from_secs(30));

        let start = Instant::now();
        backoff.wait().await;

        assert!(start.elapsed() >= delay);
        // The wait is consumed: a builder does not re-serve the same delay on
        // every loop iteration, only after another rate-limited attempt.
        assert!(backoff.retry_after.is_none());
        let start = Instant::now();
        backoff.wait().await;
        assert!(start.elapsed() < Duration::from_millis(1));
    }

    #[tokio::test]
    async fn test_revert_reports_suspects_and_removes() {
        let Mocks {
            mut mock_proposer_t,
            mut mock_tracker,
            mut mock_trigger,
            mut mock_pool,
        } = new_mocks();

        let mut seq = Sequence::new();
        add_trigger_wait_for_block_last_block(&mut mock_trigger, &mut seq, 1);

        let mined = new_head_mined(2);
        let mined_clone = mined.clone();

        mock_trigger
            .expect_wait_for_block()
            .once()
            .in_sequence(&mut seq)
            .returning(move || {
                Box::pin({
                    let mined = mined_clone.clone();
                    async move { Ok(mined) }
                })
            });
        mock_trigger
            .expect_last_block()
            .once()
            .in_sequence(&mut seq)
            .return_const(mined);

        mock_tracker.expect_address().return_const(Address::ZERO);

        mock_tracker.expect_process_update().once().returning(|_| {
            Box::pin(async {
                Ok(Some(TrackerUpdate::Mined {
                    block_number: 2,
                    nonce: 0,
                    gas_limit: None,
                    gas_used: None,
                    gas_price: None,
                    tx_hash: B256::ZERO,
                    attempt_number: 0,
                    is_success: false, // revert
                    user_op_events: vec![],
                }))
            })
        });

        let removed = B256::repeat_byte(1);
        let suspect_a = B256::repeat_byte(2);
        let suspect_b = B256::repeat_byte(3);

        mock_proposer_t.expect_process_revert().returning(move |_| {
            Box::pin(async move {
                Ok(RevertOutcome {
                    to_remove: vec![removed.into()],
                    to_mark_suspect: vec![suspect_a, suspect_b],
                })
            })
        });

        mock_pool
            .expect_report_bundle_outcome()
            .withf(move |_, ops, outcome, provider_event_active| {
                ops == &[suspect_a, suspect_b]
                    && *outcome == BundleOutcome::MarkSuspect
                    && !provider_event_active
            })
            .times(1)
            .returning(|_, _, _, _| Ok(()));
        mock_pool
            .expect_remove_ops()
            .withf(move |_, ops| ops == &[OpToRemove::from(removed)])
            .times(1)
            .returning(|_, _| Ok(()));

        let mut sender = new_sender(mock_proposer_t, mock_pool);

        // Establish pin so process_revert can find the proposer
        sender.assigner.test_establish_pin(
            Address::default(),
            &[Address::ZERO],
            (ENTRY_POINT_ADDRESS_V0_6, None),
        );

        let mut state = new_state_with(
            mock_trigger,
            mock_tracker,
            InnerState::Pending(PendingState {
                until: 3,
                fee_increase_count: 0,
            }),
        );

        // first step has no update
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();

        // second step is mined as a revert: suspects reported, removals removed
        let update = state.wait_for_trigger().await.unwrap();
        sender.step_after_trigger(&mut state, update).await.unwrap();
    }

    struct Mocks {
        mock_proposer_t: MockBundleProposerT,
        mock_tracker: MockTransactionTracker,
        mock_trigger: MockTrigger,
        mock_pool: MockPool,
    }

    fn new_mocks() -> Mocks {
        let mock_proposer_t = MockBundleProposerT::new();

        Mocks {
            mock_proposer_t,
            mock_tracker: MockTransactionTracker::new(),
            mock_trigger: MockTrigger::new(),
            mock_pool: MockPool::new(),
        }
    }

    fn new_sender(
        mock_proposer_t: MockBundleProposerT,
        mock_pool: MockPool,
    ) -> BundleSenderImpl<MockTransactionTracker, Arc<MockPool>> {
        let pool = Arc::new(mock_pool);
        let ep_address = ENTRY_POINT_ADDRESS_V0_6;

        let mut proposers: HashMap<ProposerKey, Box<dyn BundleProposerT>> = HashMap::new();
        proposers.insert((ep_address, None), Box::new(mock_proposer_t));

        // Create assigner with entrypoint info
        let entrypoints = vec![EntrypointInfo {
            address: ep_address,
            filter_id: None,
        }];

        BundleSenderImpl::new(
            "test-builder".to_string(),
            mpsc::channel(1000).1,
            ChainSpec::default(),
            broadcast::channel(1).0.subscribe(),
            MockTransactionTracker::new(),
            Box::new(TestFeeEstimator),
            Arc::new(Assigner::single_group(
                Box::new(pool.clone()),
                entrypoints,
                4, // num_signers
                1024,
                1024,
                0.50,
            )),
            Arc::new(proposers),
            pool,
            Settings {
                max_cancellation_fee_increases: 3,
                max_blocks_to_wait_for_mine: 3,
                max_replacement_underpriced_blocks: 3,
                rate_limit_backoff_initial: Duration::from_secs(1),
                rate_limit_backoff_max: Duration::from_secs(30),
            },
            broadcast::channel(1000).0,
            Arc::new(ProviderEventSignal::default()),
            None,
        )
    }

    fn new_sender_with_entrypoints(
        mock_pool: MockPool,
        entrypoints: Vec<EntrypointInfo>,
        proposers: HashMap<ProposerKey, Box<dyn BundleProposerT>>,
    ) -> BundleSenderImpl<MockTransactionTracker, Arc<MockPool>> {
        new_sender_with_group(mock_pool, None, entrypoints, proposers)
    }

    /// A sender in the worker group for `entry_point` (`None` for the legacy group), whose
    /// assigner serves `entrypoints` for that group. The entrypoints need not match the
    /// group's entry point, which lets tests simulate misrouted work.
    fn new_sender_with_group(
        mock_pool: MockPool,
        entry_point: Option<EntryPointVersion>,
        entrypoints: Vec<EntrypointInfo>,
        proposers: HashMap<ProposerKey, Box<dyn BundleProposerT>>,
    ) -> BundleSenderImpl<MockTransactionTracker, Arc<MockPool>> {
        let pool = Arc::new(mock_pool);

        BundleSenderImpl::new(
            "test-builder".to_string(),
            mpsc::channel(1000).1,
            ChainSpec::default(),
            broadcast::channel(1).0.subscribe(),
            MockTransactionTracker::new(),
            Box::new(TestFeeEstimator),
            Arc::new(
                Assigner::new(
                    Box::new(pool.clone()),
                    vec![WorkerGroup {
                        entry_point,
                        infos: entrypoints,
                        num_workers: 4,
                    }],
                    1024,
                    1024,
                    0.50,
                )
                .unwrap(),
            ),
            Arc::new(proposers),
            pool,
            Settings {
                max_cancellation_fee_increases: 3,
                max_blocks_to_wait_for_mine: 3,
                max_replacement_underpriced_blocks: 3,
                rate_limit_backoff_initial: Duration::from_secs(1),
                rate_limit_backoff_max: Duration::from_secs(30),
            },
            broadcast::channel(1000).0,
            Arc::new(ProviderEventSignal::default()),
            entry_point,
        )
    }

    fn add_trigger_no_update_last_block(
        mock_trigger: &mut MockTrigger,
        seq: &mut Sequence,
        block_number: u64,
    ) {
        mock_trigger
            .expect_wait_for_trigger()
            .once()
            .in_sequence(seq)
            .returning(move || Box::pin(async move { Ok(None) }));
        mock_trigger
            .expect_last_block()
            .return_const(new_head(block_number));
    }

    fn add_trigger_wait_for_block_last_block(
        mock_trigger: &mut MockTrigger,
        seq: &mut Sequence,
        block_number: u64,
    ) {
        mock_trigger
            .expect_wait_for_block()
            .once()
            .in_sequence(seq)
            .returning(move || Box::pin(async move { Ok(new_head(block_number)) }));

        // this gets called twice after a trigger
        for _ in 0..2 {
            mock_trigger
                .expect_last_block()
                .once()
                .in_sequence(seq)
                .return_const(new_head(block_number));
        }

        mock_trigger
            .expect_builder_must_wait_for_trigger()
            .return_const(false);
    }

    fn new_head(block_number: u64) -> NewHead {
        NewHead {
            block_number,
            block_hash: B256::ZERO,
            block_timestamp: Some(0),
            address_updates: vec![],
        }
    }

    fn new_head_mined(block_number: u64) -> NewHead {
        NewHead {
            block_number,
            block_hash: B256::ZERO,
            block_timestamp: Some(0),
            address_updates: vec![AddressUpdate {
                address: Address::ZERO,
                nonce: Some(0),
                balance: U256::ZERO,
                mined_tx_hashes: vec![B256::ZERO],
            }],
        }
    }

    fn bundle_data(ops: Vec<(Address, B256)>) -> BundleData {
        BundleData {
            tx: rundler_provider::TransactionRequest::default(),
            expected_storage: Default::default(),
            gas_fees: GasFees::default(),
            ops,
            rejected_ops: vec![],
            suspect_op_hashes: vec![],
            entity_updates: vec![],
        }
    }

    fn pool_op_summary(entry_point: Address, sender: Address) -> PoolOperationSummary {
        PoolOperationSummary {
            hash: B256::ZERO,
            sender,
            entry_point,
            sim_block_number: 0,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            gas_limit: 0,
            bundler_sponsorship_max_cost: None,
            suspect: false,
            reservoir: false,
        }
    }

    fn mock_make_bundle(
        proposer: &mut MockBundleProposerT,
        times: usize,
        ops: Vec<(Address, B256)>,
    ) {
        proposer
            .expect_make_bundle()
            .times(times)
            .returning(move |_| {
                let ops = ops.clone();
                Box::pin(async { Ok(bundle_data(ops)) })
            });
    }

    fn setup_tracker_default(mock_tracker: &mut MockTransactionTracker) {
        mock_tracker.expect_get_state().returning(|| {
            Ok(TrackerState {
                nonce: 0,
                balance: U256::ZERO,
                required_fees: None,
            })
        });
        mock_tracker.expect_address().return_const(Address::ZERO);
        mock_tracker
            .expect_num_pending_transactions()
            .return_const(0_usize);
    }

    fn new_state_with(
        trigger: MockTrigger,
        tracker: MockTransactionTracker,
        inner: InnerState,
    ) -> SenderMachineState<MockTransactionTracker, MockTrigger> {
        SenderMachineState {
            trigger,
            transaction_tracker: tracker,
            send_bundle_response: None,
            inner,
            requires_reset: false,
            condition_not_met: false,
        }
    }

    fn demo_pool_op() -> PoolOperation {
        PoolOperation {
            uo: UserOperation::default().into(),
            entry_point: Address::random(),
            aggregator: None,
            valid_time_range: ValidTimeRange::all_time(),
            expected_code_hash: B256::random(),
            sim_block_hash: B256::random(),
            sim_block_number: 0,
            account_is_staked: true,
            entity_infos: EntityInfos::default(),
            da_gas_data: rundler_types::da::DAGasData::Empty,
            filter_id: None,
            perms: UserOperationPermissions::default(),
            sender_is_7702: false,
            reservoir_gas: None,
        }
    }
}

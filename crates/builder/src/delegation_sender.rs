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
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use alloy_network::TransactionBuilder7702;
use alloy_primitives::B256;
use anyhow::Context;
use rundler_provider::{EvmProvider, FeeEstimator, TransactionRequest};
use rundler_signer::SignerManager;
use rundler_task::GracefulShutdown;
use rundler_types::{
    GasFees,
    authorization::Eip7702Auth,
    builder::{BuilderError, BuilderResult, DelegationId, DelegationStatus},
    pool::NewHead,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{info, warn};

/// EIP-4337 intrinsic gas for a type-4 transaction.
const DELEGATION_BASE_GAS: u64 = 21_000;
/// Extra buffer added on top of the calculated cost.
const DELEGATION_GAS_BUFFER: u64 = 50_000;

/// Number of blocks to retain mined delegation records before pruning.
const MINED_RETENTION_BLOCKS: u64 = 100;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn delegation_gas_limit(n_auths: usize, gas_per_auth: u64) -> u64 {
    DELEGATION_BASE_GAS + n_auths as u64 * gas_per_auth + DELEGATION_GAS_BUFFER
}

/// Settings for the delegation sender.
#[derive(Debug, Clone)]
pub(crate) struct Settings {
    /// Number of blocks to wait before considering a tx stuck and bumping fees.
    pub max_blocks_to_wait_for_mine: u64,
    /// Maximum number of fee bumps before giving up entirely.
    pub max_fee_bumps: u64,
    /// Percentage to increase fees on each bump (e.g. 10 = 10 %).
    pub fee_bump_percent: u32,
    /// Maximum gas per delegation tx — used to cap the number of auths per batch.
    pub max_delegation_gas: u64,
    /// Gas charged per EIP-7702 authorization
    pub gas_per_auth: u64,
}

/// Actions that can be sent to the delegation sender task.
pub(crate) enum DelegationSenderAction {
    /// Submit a new delegation. The responder receives the [`DelegationId`] immediately;
    /// use [`DelegationSenderAction::GetStatus`] to poll for the mined tx hash.
    Send {
        auth: Eip7702Auth,
        /// Unix timestamp (seconds) after which the delegation is dropped unsubmitted.
        /// `None` means no expiry.
        valid_until: Option<u64>,
        responder: oneshot::Sender<DelegationId>,
    },
    /// Query the current status of a previously submitted delegation.
    GetStatus {
        id: DelegationId,
        responder: oneshot::Sender<DelegationStatus>,
    },
    /// Internal: the mined record for a resubmitted delegation has no receipt on chain
    /// (the transaction was reorged out), so discard it and send the delegation again.
    RequeueOrphaned {
        auth: Eip7702Auth,
        valid_until: Option<u64>,
        tx_hash: B256,
        responder: oneshot::Sender<DelegationId>,
    },
}

/// Handle to the long-running delegation sender task.
///
/// Cheap to clone; all methods communicate through an internal channel.
#[derive(Clone)]
pub struct DelegationSenderHandle {
    action_tx: mpsc::Sender<DelegationSenderAction>,
}

impl DelegationSenderHandle {
    pub(crate) async fn send_delegation(
        &self,
        auth: Eip7702Auth,
        valid_until: Option<u64>,
    ) -> BuilderResult<DelegationId> {
        let (tx, rx) = oneshot::channel();
        self.action_tx
            .send(DelegationSenderAction::Send {
                auth,
                valid_until,
                responder: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("delegation sender task closed"))?;
        rx.await
            .map_err(|_| BuilderError::Other(anyhow::anyhow!("delegation sender task closed")))
    }

    pub(crate) async fn get_delegation_status(
        &self,
        id: DelegationId,
    ) -> BuilderResult<DelegationStatus> {
        let (tx, rx) = oneshot::channel();
        self.action_tx
            .send(DelegationSenderAction::GetStatus { id, responder: tx })
            .await
            .map_err(|_| anyhow::anyhow!("delegation sender task closed"))?;
        rx.await
            .map_err(|_| BuilderError::Other(anyhow::anyhow!("delegation sender task closed")))
    }
}

/// Internal completion event sent from a per-batch sub-task back to the main loop.
struct CompletionEvent {
    ids: Vec<DelegationId>,
    result: anyhow::Result<B256>,
}

/// Long-running task that owns delegation state and processes requests.
///
/// Mirrors the `BundleSender` pattern: callers communicate through a channel
/// ([`DelegationSenderHandle`]) and this task serialises state updates, so no
/// shared-memory locks are needed.
///
/// Incoming delegations are buffered in a queue. On each new block (and
/// immediately on receipt) the task attempts to drain the queue by acquiring
/// a free signer and spawning a [`DelegationSenderCore`] for each batch of up
/// to [`MAX_BATCH_SIZE`] authorizations.  Multiple authorizations are packed
/// into a single type-4 transaction, reducing signer contention and cutting
/// the per-delegation tx-overhead when the system is under load.
pub(crate) struct DelegationSenderTask<E, F> {
    action_tx: mpsc::Sender<DelegationSenderAction>,
    action_rx: mpsc::Receiver<DelegationSenderAction>,
    completion_tx: mpsc::Sender<CompletionEvent>,
    completion_rx: mpsc::Receiver<CompletionEvent>,
    /// Incoming delegations waiting for a free signer. Third element is the optional
    /// expiry deadline (Unix timestamp in seconds).
    queue: VecDeque<(DelegationId, Eip7702Auth, Option<u64>)>,
    /// Delegations that have been submitted and are waiting to mine.
    pending: HashSet<DelegationId>,
    /// Delegations that have mined, with their (tx_hash, block_number).
    /// Entries are pruned after MINED_RETENTION_BLOCKS.
    mined: HashMap<DelegationId, (B256, u64)>,
    current_block: u64,
    /// Shared broadcast sender — used to subscribe a fresh receiver for each delegation sub-task.
    heads_tx: broadcast::Sender<Arc<NewHead>>,
    // Core sender dependencies
    signer_manager: Arc<dyn SignerManager>,
    provider: E,
    fee_estimator: F,
    settings: Settings,
}

impl<E, F> DelegationSenderTask<E, F> {
    /// Queue a delegation for sending and return its id.
    ///
    /// A delegation that is already queued or in flight is not queued again. Expired queue
    /// entries are dropped first so a resubmission with a new deadline is not discarded.
    fn enqueue(&mut self, auth: Eip7702Auth, valid_until: Option<u64>, now: u64) -> DelegationId {
        self.drop_expired(now);
        let id = DelegationId::from_auth(&auth);
        if self.pending.contains(&id) {
            return id;
        }
        self.pending.insert(id.clone());
        self.queue.push_back((id.clone(), auth, valid_until));
        id
    }

    /// Forget the mined record for `id` if it still points at `tx_hash`, then queue the
    /// delegation again. If the record points at a different transaction, the delegation was
    /// already sent again and nothing is queued.
    fn requeue_orphaned(
        &mut self,
        auth: Eip7702Auth,
        valid_until: Option<u64>,
        tx_hash: B256,
        now: u64,
    ) -> DelegationId {
        let id = DelegationId::from_auth(&auth);
        match self.mined.get(&id) {
            Some((hash, _)) if *hash == tx_hash => {
                self.mined.remove(&id);
            }
            // A concurrent retry already replaced the orphaned transaction.
            Some(_) => return id,
            None => {}
        }
        self.enqueue(auth, valid_until, now)
    }

    /// Current status of `id`. Expired queue entries are dropped first so they are not
    /// reported as pending.
    fn status(&mut self, id: &DelegationId, now: u64) -> DelegationStatus {
        self.drop_expired(now);
        if self.pending.contains(id) {
            DelegationStatus::Pending
        } else if let Some(&(tx_hash, _)) = self.mined.get(id) {
            DelegationStatus::Mined { tx_hash }
        } else {
            DelegationStatus::Unknown
        }
    }

    /// Drop delegations whose `valid_until` deadline is strictly before `now`.
    ///
    /// Removed entries are also purged from `pending` so their status returns
    /// `Unknown` rather than stale `Pending`.
    fn drop_expired(&mut self, now: u64) {
        let mut i = 0;
        while i < self.queue.len() {
            let (id, _, valid_until) = &self.queue[i];
            if valid_until.is_some_and(|deadline| now > deadline) {
                let id = id.clone();
                warn!("dropping expired delegation {id}");
                self.queue.remove(i);
                self.pending.remove(&id);
            } else {
                i += 1;
            }
        }
    }
}

impl<E, F> DelegationSenderTask<E, F>
where
    E: EvmProvider + Clone + Send + Sync + 'static,
    F: FeeEstimator + Clone + Send + Sync + 'static,
{
    /// Create the task and its associated handle.
    pub(crate) fn new(
        signer_manager: Arc<dyn SignerManager>,
        provider: E,
        fee_estimator: F,
        settings: Settings,
        heads_tx: broadcast::Sender<Arc<NewHead>>,
    ) -> (Self, DelegationSenderHandle) {
        let (action_tx, action_rx) = mpsc::channel(1024);
        let (completion_tx, completion_rx) = mpsc::channel(1024);
        let task = Self {
            action_tx: action_tx.clone(),
            action_rx,
            completion_tx,
            completion_rx,
            queue: VecDeque::new(),
            pending: HashSet::new(),
            mined: HashMap::new(),
            current_block: 0,
            heads_tx,
            signer_manager,
            provider,
            fee_estimator,
            settings,
        };
        let handle = DelegationSenderHandle { action_tx };
        (task, handle)
    }

    /// Drain as many queued delegations as possible, one signer per batch.
    ///
    /// Each call to `lease_signer` is non-blocking; if no signer is free the
    /// loop stops and the remaining entries stay in the queue for the next
    /// drain attempt (on the next block or the next `Send` action).
    fn try_drain_queue(&mut self) {
        self.drop_expired(now_secs());

        while !self.queue.is_empty() {
            let Some(signer) = self.signer_manager.lease_signer() else {
                break;
            };

            let max_auths = ((self
                .settings
                .max_delegation_gas
                .saturating_sub(DELEGATION_BASE_GAS)
                .saturating_sub(DELEGATION_GAS_BUFFER))
                / self.settings.gas_per_auth) as usize;
            let batch_size = self.queue.len().min(max_auths.max(1));
            let batch: Vec<(DelegationId, Eip7702Auth, Option<u64>)> =
                self.queue.drain(..batch_size).collect();
            let ids: Vec<DelegationId> = batch.iter().map(|(id, _, _)| id.clone()).collect();
            let auths: Vec<Eip7702Auth> = batch.into_iter().map(|(_, auth, _)| auth).collect();

            tracing::debug!(
                "delegation sender: draining batch of {} (queue remaining: {})",
                ids.len(),
                self.queue.len(),
            );

            let core = DelegationSenderCore {
                signer_manager: self.signer_manager.clone(),
                provider: self.provider.clone(),
                fee_estimator: self.fee_estimator.clone(),
                settings: self.settings.clone(),
            };
            let heads_rx = self.heads_tx.subscribe();
            let completion_tx = self.completion_tx.clone();
            tokio::spawn(async move {
                let result = core.send(signer, auths, heads_rx).await;
                let _ = completion_tx.send(CompletionEvent { ids, result }).await;
            });
        }
    }

    /// Answer a resubmission of a delegation that has a mined record.
    ///
    /// The receipt is looked up off the actor loop. If the transaction is still on chain
    /// the existing id is returned; if it was reorged out the delegation is sent again.
    fn confirm_mined(
        &self,
        auth: Eip7702Auth,
        valid_until: Option<u64>,
        tx_hash: B256,
        responder: oneshot::Sender<DelegationId>,
    ) {
        let provider = self.provider.clone();
        let action_tx = self.action_tx.clone();
        tokio::spawn(async move {
            match provider.get_transaction_receipt(tx_hash).await {
                Ok(None) => {
                    let _ = action_tx
                        .send(DelegationSenderAction::RequeueOrphaned {
                            auth,
                            valid_until,
                            tx_hash,
                            responder,
                        })
                        .await;
                }
                _ => {
                    let _ = responder.send(DelegationId::from_auth(&auth));
                }
            }
        });
    }

    /// Run the delegation sender task until shutdown.
    pub(crate) async fn run(mut self, shutdown: GracefulShutdown) {
        let mut heads_rx = self.heads_tx.subscribe();

        loop {
            tokio::select! {
                _ = shutdown.clone() => return,

                head = heads_rx.recv() => {
                    match head {
                        Ok(h) => {
                            self.current_block = h.block_number;
                            tracing::debug!("delegation sender: new block {}", h.block_number);
                            let cutoff = self.current_block.saturating_sub(MINED_RETENTION_BLOCKS);
                            self.mined.retain(|_, (_, mined_block)| *mined_block >= cutoff);
                            self.try_drain_queue();
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            warn!("delegation sender heads receiver lagged by {n} blocks");
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            tracing::error!("heads broadcast closed in delegation sender task");
                            return;
                        }
                    }
                }

                Some(event) = self.completion_rx.recv() => {
                    for id in &event.ids {
                        self.pending.remove(id);
                    }
                    if let Ok(tx_hash) = event.result {
                        for id in event.ids {
                            self.mined.insert(id, (tx_hash, self.current_block));
                        }
                    }
                }

                Some(action) = self.action_rx.recv() => {
                    match action {
                        DelegationSenderAction::Send { auth, valid_until, responder } => {
                            let id = DelegationId::from_auth(&auth);
                            let mined_tx = self.mined.get(&id).map(|&(tx_hash, _)| tx_hash);
                            match mined_tx {
                                Some(tx_hash) => self.confirm_mined(
                                    auth, valid_until, tx_hash, responder,
                                ),
                                None => {
                                    let id = self.enqueue(auth, valid_until, now_secs());
                                    let _ = responder.send(id);
                                    self.try_drain_queue();
                                }
                            }
                        }

                        DelegationSenderAction::RequeueOrphaned { auth, valid_until, tx_hash, responder } => {
                            let id = self.requeue_orphaned(auth, valid_until, tx_hash, now_secs());
                            let _ = responder.send(id);
                            self.try_drain_queue();
                        }

                        DelegationSenderAction::GetStatus { id, responder } => {
                            let _ = responder.send(self.status(&id, now_secs()));
                        }
                    }
                }
            }
        }
    }
}

/// Core send logic: submits a batch of delegations as a single type-4 tx and
/// waits for it to mine, with fee-bump retries.
struct DelegationSenderCore<E, F> {
    signer_manager: Arc<dyn SignerManager>,
    provider: E,
    fee_estimator: F,
    settings: Settings,
}

impl<E, F> DelegationSenderCore<E, F>
where
    E: EvmProvider,
    F: FeeEstimator,
{
    async fn send(
        &self,
        signer: rundler_signer::SignerLease,
        auths: Vec<Eip7702Auth>,
        heads_rx: broadcast::Receiver<Arc<NewHead>>,
    ) -> anyhow::Result<B256> {
        let result = self.run(&signer, auths, heads_rx).await;
        // This path sends transactions from the signer's address, advancing its
        // nonce outside the bundle sender's tracking. Invalidate the cached
        // account state so the next consumer to lease this address re-reads the
        // nonce from chain rather than reusing a now-stale cached value.
        self.signer_manager
            .invalidate_account_state(signer.address());
        self.signer_manager.return_lease(signer);
        result
    }

    async fn run(
        &self,
        signer: &rundler_signer::SignerLease,
        auths: Vec<Eip7702Auth>,
        mut heads_rx: broadcast::Receiver<Arc<NewHead>>,
    ) -> anyhow::Result<B256> {
        // Nonce the tx will use. Held constant across fee-bump retries so each
        // replacement supersedes the previous pending tx rather than queuing behind it.
        let nonce = self
            .provider
            .get_transaction_count(signer.address(), None)
            .await
            .context("failed to get signer nonce")?;

        let (initial_fees, _) = self
            .fee_estimator
            .latest_bundle_fees()
            .await
            .context("failed to get bundle fees")?;

        let mut current_fees = initial_fees;

        for attempt in 0..=self.settings.max_fee_bumps {
            if attempt > 0 {
                current_fees = current_fees.increase_by_percent(self.settings.fee_bump_percent);
                info!(
                    "bumping delegation fees (attempt {attempt}): \
                     max_fee={}, priority_fee={}",
                    current_fees.max_fee_per_gas, current_fees.max_priority_fee_per_gas,
                );
            }

            let tx_hash = self.submit_tx(signer, &auths, nonce, current_fees).await?;
            info!(
                "delegation batch of {} submitted (attempt {attempt}): {tx_hash}",
                auths.len(),
            );

            // `until_block` is set lazily on the first head event so the timeout
            // is relative to the block that arrives after submission rather than
            // requiring an extra RPC call.
            let mut until_block: Option<u64> = None;

            let timed_out = loop {
                let head = match heads_rx.recv().await {
                    Ok(h) => h,
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("delegation sender heads receiver lagged by {n} blocks");
                        // We may have missed the mining event. Check the receipt
                        // before continuing to wait.
                        if self.receipt_exists(tx_hash).await {
                            info!("delegation batch {tx_hash} confirmed (after lag)");
                            return Ok(tx_hash);
                        }
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        anyhow::bail!("new-heads broadcast channel closed unexpectedly");
                    }
                };

                let block_number = head.block_number;
                let until = *until_block
                    .get_or_insert(block_number + self.settings.max_blocks_to_wait_for_mine);

                if let Some(update) = head
                    .address_updates
                    .iter()
                    .find(|u| u.address == signer.address())
                {
                    // Happy path: pool reported our tx hash in this block's update.
                    if update.mined_tx_hashes.contains(&tx_hash) {
                        info!("delegation batch {tx_hash} mined at block {block_number}");
                        return Ok(tx_hash);
                    }

                    // A tx at or above our nonce mined but it wasn't ours according
                    // to this block's update. Two possibilities:
                    //   1. We lagged earlier and our tx mined in a previous block.
                    //   2. Another tx consumed our nonce (replacement or external).
                    // Fetch the receipt to disambiguate before bailing.
                    if update.nonce.is_some_and(|n| n >= nonce) {
                        if self.receipt_exists(tx_hash).await {
                            info!("delegation batch {tx_hash} confirmed (via receipt)");
                            return Ok(tx_hash);
                        }
                        anyhow::bail!(
                            "signer nonce {nonce} was consumed by another transaction \
                             while awaiting delegation batch"
                        );
                    }
                }

                if block_number >= until {
                    break true;
                }
            };

            if timed_out {
                warn!(
                    "delegation batch {tx_hash} not mined after {} blocks (attempt {attempt})",
                    self.settings.max_blocks_to_wait_for_mine,
                );
                // One last receipt check: the tx may have mined in the window
                // just before the timeout fired without triggering an update.
                if self.receipt_exists(tx_hash).await {
                    info!("delegation batch {tx_hash} confirmed (receipt at timeout)");
                    return Ok(tx_hash);
                }
            }
        }

        anyhow::bail!(
            "delegation batch not mined after {} fee bump attempts",
            self.settings.max_fee_bumps,
        )
    }

    async fn submit_tx(
        &self,
        signer: &rundler_signer::SignerLease,
        auths: &[Eip7702Auth],
        nonce: u64,
        fees: GasFees,
    ) -> anyhow::Result<B256> {
        // Send to the bundler's own signer address to avoid executing any fallback
        // code the EOA may have acquired from the delegation.
        let tx = TransactionRequest::default()
            .to(signer.address())
            .nonce(nonce)
            .gas_limit(delegation_gas_limit(
                auths.len(),
                self.settings.gas_per_auth,
            ))
            .max_fee_per_gas(fees.max_fee_per_gas)
            .max_priority_fee_per_gas(fees.max_priority_fee_per_gas)
            .with_authorization_list(auths.iter().map(|a| a.clone().into()).collect());

        let raw_tx = signer
            .sign_tx_raw(tx)
            .await
            .context("failed to sign delegation transaction")?;

        self.provider
            .send_raw_transaction(raw_tx)
            .await
            .context("failed to submit delegation transaction")
    }

    /// Returns `true` if a transaction receipt exists for `tx_hash`.
    async fn receipt_exists(&self, tx_hash: B256) -> bool {
        matches!(
            self.provider.get_transaction_receipt(tx_hash).await,
            Ok(Some(_))
        )
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Address;
    use rundler_provider::{MockEvmProvider, MockFeeEstimator};
    use rundler_signer::{CachedAccountState, SignerLease};
    use rundler_types::authorization::Eip7702Auth;

    use super::*;

    // Minimal stand-in that holds only the state touched by `drop_expired`.
    // Avoids the need for real/mock providers or signers.
    struct StubTask {
        queue: VecDeque<(DelegationId, Eip7702Auth, Option<u64>)>,
        pending: HashSet<DelegationId>,
    }

    impl StubTask {
        fn new() -> Self {
            Self {
                queue: VecDeque::new(),
                pending: HashSet::new(),
            }
        }

        fn drop_expired(&mut self, now: u64) {
            let mut i = 0;
            while i < self.queue.len() {
                let (id, _, valid_until) = &self.queue[i];
                if valid_until.is_some_and(|deadline| now > deadline) {
                    let id = id.clone();
                    self.queue.remove(i);
                    self.pending.remove(&id);
                } else {
                    i += 1;
                }
            }
        }
    }

    fn make_auth(seed: u8) -> Eip7702Auth {
        Eip7702Auth::new_dummy(1, Address::with_last_byte(seed))
    }

    #[test]
    fn expired_delegation_removed_from_queue_and_pending() {
        let mut task = StubTask::new();
        let auth = make_auth(1);
        let id = DelegationId::from_auth(&auth);

        task.queue.push_back((id.clone(), auth, Some(100)));
        task.pending.insert(id.clone());

        task.drop_expired(200);

        assert!(
            task.queue.is_empty(),
            "expired entry should be removed from queue"
        );
        assert!(
            !task.pending.contains(&id),
            "expired entry should be removed from pending"
        );
    }

    #[test]
    fn non_expired_delegation_stays_in_queue() {
        let mut task = StubTask::new();
        let auth = make_auth(2);
        let id = DelegationId::from_auth(&auth);

        task.queue
            .push_back((id.clone(), auth, Some(1_000_000_000_000)));
        task.pending.insert(id.clone());

        task.drop_expired(200);

        assert_eq!(task.queue.len(), 1, "non-expired entry should remain");
        assert!(task.pending.contains(&id));
    }

    #[test]
    fn no_expiry_delegation_is_never_dropped() {
        let mut task = StubTask::new();
        let auth = make_auth(3);
        let id = DelegationId::from_auth(&auth);

        task.queue.push_back((id.clone(), auth, None));
        task.pending.insert(id.clone());

        task.drop_expired(u64::MAX);

        assert_eq!(
            task.queue.len(),
            1,
            "entry with no expiry should never be dropped"
        );
        assert!(task.pending.contains(&id));
    }

    #[test]
    fn only_expired_delegations_removed_from_mixed_queue() {
        let mut task = StubTask::new();

        let auth_exp1 = make_auth(1);
        let id_exp1 = DelegationId::from_auth(&auth_exp1);
        let auth_ok = make_auth(2);
        let id_ok = DelegationId::from_auth(&auth_ok);
        let auth_exp2 = make_auth(3);
        let id_exp2 = DelegationId::from_auth(&auth_exp2);
        let auth_none = make_auth(4);
        let id_none = DelegationId::from_auth(&auth_none);

        task.queue.push_back((id_exp1.clone(), auth_exp1, Some(50)));
        task.queue.push_back((id_ok.clone(), auth_ok, Some(500)));
        task.queue.push_back((id_exp2.clone(), auth_exp2, Some(99)));
        task.queue.push_back((id_none.clone(), auth_none, None));
        for id in [&id_exp1, &id_ok, &id_exp2, &id_none] {
            task.pending.insert(id.clone());
        }

        task.drop_expired(100);

        assert_eq!(task.queue.len(), 2, "two non-expired entries should remain");
        assert!(!task.pending.contains(&id_exp1));
        assert!(!task.pending.contains(&id_exp2));
        assert!(task.pending.contains(&id_ok));
        assert!(task.pending.contains(&id_none));
    }

    #[test]
    fn deadline_equal_to_now_is_not_expired() {
        let mut task = StubTask::new();
        let auth = make_auth(5);
        let id = DelegationId::from_auth(&auth);

        task.queue.push_back((id.clone(), auth, Some(100)));
        task.pending.insert(id.clone());

        // condition is `now > deadline`, so now == deadline should NOT expire
        task.drop_expired(100);

        assert_eq!(task.queue.len(), 1, "deadline == now should not expire");
        assert!(task.pending.contains(&id));
    }

    struct NoSignerManager;

    #[async_trait::async_trait]
    impl SignerManager for NoSignerManager {
        fn addresses(&self) -> Vec<Address> {
            vec![]
        }
        fn available(&self) -> usize {
            0
        }
        async fn wait_for_available(&self, _num_required: usize) -> rundler_signer::Result<()> {
            Ok(())
        }
        fn lease_signer(&self) -> Option<SignerLease> {
            None
        }
        fn lease_signer_for(
            &self,
            _entry_point: rundler_types::EntryPointVersion,
        ) -> Option<SignerLease> {
            None
        }
        fn lease_signer_by_address(&self, _address: &Address) -> Option<SignerLease> {
            None
        }
        fn return_lease(&self, _lease: SignerLease) {}
        fn cached_account_state(&self, _address: Address) -> Option<CachedAccountState> {
            None
        }
        fn set_account_state(
            &self,
            _address: Address,
            _nonce: u64,
            _balance: alloy_primitives::U256,
        ) {
        }
        fn invalidate_account_state(&self, _address: Address) {}
        fn update_balances(&self, _balances: Vec<(Address, alloy_primitives::U256)>) {}
        fn fund_signers(&self) -> rundler_signer::Result<()> {
            Ok(())
        }
    }

    fn new_task_with(
        provider: MockEvmProvider,
    ) -> DelegationSenderTask<Arc<MockEvmProvider>, Arc<MockFeeEstimator>> {
        let (heads_tx, _) = broadcast::channel(16);
        let (task, _handle) = DelegationSenderTask::new(
            Arc::new(NoSignerManager),
            Arc::new(provider),
            Arc::new(MockFeeEstimator::new()),
            Settings {
                max_blocks_to_wait_for_mine: 3,
                max_fee_bumps: 3,
                fee_bump_percent: 10,
                max_delegation_gas: 1_000_000,
                gas_per_auth: 25_000,
            },
            heads_tx,
        );
        task
    }

    fn new_task() -> DelegationSenderTask<Arc<MockEvmProvider>, Arc<MockFeeEstimator>> {
        new_task_with(MockEvmProvider::new())
    }

    fn receipt() -> rundler_provider::TransactionReceipt {
        rundler_provider::WithOtherFields::new(alloy_rpc_types_eth::TransactionReceipt {
            inner: rundler_provider::AnyReceiptEnvelope {
                inner: rundler_provider::ReceiptWithBloom::default(),
                r#type: 0,
            },
            transaction_hash: B256::ZERO,
            transaction_index: None,
            block_hash: None,
            block_number: None,
            gas_used: 0,
            effective_gas_price: 0,
            blob_gas_used: None,
            blob_gas_price: None,
            from: Address::ZERO,
            to: None,
            contract_address: None,
        })
    }

    #[test]
    fn duplicate_send_is_queued_once() {
        let mut task = new_task();
        let auth = make_auth(10);

        let first = task.enqueue(auth.clone(), None, 0);
        let second = task.enqueue(auth.clone(), Some(123), 0);

        assert_eq!(first, second);
        assert_eq!(first, DelegationId::from_auth(&auth));
        assert_eq!(task.queue.len(), 1);
        assert!(task.pending.contains(&first));
    }

    #[test]
    fn in_flight_send_is_not_queued_again() {
        let mut task = new_task();
        let auth = make_auth(11);

        let id = task.enqueue(auth.clone(), None, 0);
        // Simulate the queue entry having been drained into an in-flight batch.
        task.queue.clear();

        assert_eq!(task.enqueue(auth, None, 0), id);
        assert!(task.queue.is_empty());
        assert!(task.pending.contains(&id));
    }

    #[test]
    fn send_after_failed_attempt_is_queued_again() {
        let mut task = new_task();
        let auth = make_auth(13);

        let id = task.enqueue(auth.clone(), None, 0);
        task.queue.clear();
        task.pending.remove(&id);

        assert_eq!(task.enqueue(auth, None, 0), id);
        assert_eq!(task.queue.len(), 1);
    }

    #[test]
    fn resend_replaces_expired_queued_entry() {
        let mut task = new_task();
        let auth = make_auth(14);

        let id = task.enqueue(auth.clone(), Some(100), 50);
        // The old entry has expired but has not been swept yet.
        assert_eq!(task.enqueue(auth, None, 200), id);

        assert_eq!(task.queue.len(), 1);
        assert_eq!(task.queue[0].2, None);
        assert!(task.pending.contains(&id));
    }

    #[test]
    fn resend_with_unexpired_entry_keeps_original() {
        let mut task = new_task();
        let auth = make_auth(15);

        task.enqueue(auth.clone(), Some(100), 50);
        task.enqueue(auth, None, 60);

        assert_eq!(task.queue.len(), 1);
        assert_eq!(task.queue[0].2, Some(100));
    }

    #[tokio::test]
    async fn resend_of_mined_delegation_with_receipt_is_not_queued() {
        let auth = make_auth(12);
        let id = DelegationId::from_auth(&auth);
        let tx_hash = B256::with_last_byte(9);

        let mut provider = MockEvmProvider::new();
        provider
            .expect_get_transaction_receipt()
            .withf(move |h| *h == tx_hash)
            .returning(|_| Ok(Some(receipt())));
        let mut task = new_task_with(provider);
        task.mined.insert(id.clone(), (tx_hash, 5));

        let (responder, rx) = oneshot::channel();
        task.confirm_mined(auth, None, tx_hash, responder);

        assert_eq!(rx.await.unwrap(), id);
        assert!(task.action_rx.try_recv().is_err());
        assert!(task.queue.is_empty());
        assert!(task.mined.contains_key(&id));
    }

    #[tokio::test]
    async fn resend_of_orphaned_mined_delegation_is_queued_again() {
        let auth = make_auth(16);
        let id = DelegationId::from_auth(&auth);
        let tx_hash = B256::with_last_byte(9);

        let mut provider = MockEvmProvider::new();
        provider
            .expect_get_transaction_receipt()
            .returning(|_| Ok(None));
        let mut task = new_task_with(provider);
        task.mined.insert(id.clone(), (tx_hash, 5));

        let (responder, _rx) = oneshot::channel();
        task.confirm_mined(auth, None, tx_hash, responder);

        let Some(DelegationSenderAction::RequeueOrphaned {
            auth,
            valid_until,
            tx_hash: orphaned,
            ..
        }) = task.action_rx.recv().await
        else {
            panic!("expected a requeue action");
        };
        assert_eq!(task.requeue_orphaned(auth, valid_until, orphaned, 0), id);

        assert!(!task.mined.contains_key(&id));
        assert_eq!(task.queue.len(), 1);
        assert!(task.pending.contains(&id));
    }

    #[test]
    fn requeue_with_a_newer_mined_record_does_not_queue() {
        let mut task = new_task();
        let auth = make_auth(17);
        let id = DelegationId::from_auth(&auth);
        let newer = B256::with_last_byte(2);
        task.mined.insert(id.clone(), (newer, 5));

        let returned = task.requeue_orphaned(auth, None, B256::with_last_byte(1), 0);

        assert_eq!(returned, id);
        assert_eq!(task.mined.get(&id), Some(&(newer, 5)));
        assert!(task.queue.is_empty());
        assert!(!task.pending.contains(&id));
    }

    #[test]
    fn expired_queued_entry_is_not_reported_pending() {
        let mut task = new_task();
        let auth = make_auth(18);
        let id = task.enqueue(auth, Some(100), 50);

        assert_eq!(task.status(&id, 60), DelegationStatus::Pending);
        assert_eq!(task.status(&id, 200), DelegationStatus::Unknown);
        assert!(task.queue.is_empty());
    }
}

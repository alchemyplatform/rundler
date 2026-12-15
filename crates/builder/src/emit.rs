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

use std::{fmt::Display, sync::Arc};

use alloy_primitives::{Address, B256, U256};
use rundler_provider::TransactionRequest;
use rundler_sim::{SimulationError, ViolationError};
use rundler_types::{
    GasFees, TIME_RANGE_BUFFER, Timestamp, ValidTimeRange,
    pool::{OpRejection, OpRejectionKind, SimulationViolation},
};
use rundler_utils::strs;

/// Builder event
#[derive(Clone, Debug)]
pub struct BuilderEvent {
    /// Builder tag that emitted the event
    pub tag: String,
    /// Event kind
    pub kind: BuilderEventKind,
}

impl BuilderEvent {
    pub(crate) fn new(tag: String, kind: BuilderEventKind) -> Self {
        Self { tag, kind }
    }

    pub(crate) fn formed_bundle(
        tag: String,
        tx_details: Option<BundleTxDetails>,
        nonce: u64,
        fee_increase_count: u64,
        required_fees: Option<GasFees>,
    ) -> Self {
        Self::new(
            tag,
            BuilderEventKind::FormedBundle {
                tx_details,
                nonce,
                fee_increase_count,
                required_fees,
            },
        )
    }

    pub(crate) fn transaction_mined(
        tag: String,
        tx_hash: B256,
        nonce: u64,
        block_number: u64,
    ) -> Self {
        Self::new(
            tag,
            BuilderEventKind::TransactionMined {
                tx_hash,
                nonce,
                block_number,
            },
        )
    }

    pub(crate) fn latest_transaction_dropped(tag: String, nonce: u64) -> Self {
        Self::new(tag, BuilderEventKind::LatestTransactionDropped { nonce })
    }

    pub(crate) fn nonce_used_for_other_transaction(tag: String, nonce: u64) -> Self {
        Self::new(
            tag,
            BuilderEventKind::NonceUsedForOtherTransaction { nonce },
        )
    }

    pub(crate) fn skipped_op(tag: String, op_hash: B256, reason: SkipReason) -> Self {
        Self::new(tag, BuilderEventKind::SkippedOp { op_hash, reason })
    }

    pub(crate) fn rejected_op(tag: String, op_hash: B256, reason: OpRejectionReason) -> Self {
        Self::new(tag, BuilderEventKind::RejectedOp { op_hash, reason })
    }
}

/// BuilderEventKind
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum BuilderEventKind {
    /// A bundle was formed
    FormedBundle {
        /// Details of the transaction that was sent
        /// If `None`, means that the bundle contained no operations and so no
        /// transaction was created.
        tx_details: Option<BundleTxDetails>,
        /// Nonce of the transaction that was sent
        nonce: u64,
        /// Number of times fees were increased
        fee_increase_count: u64,
        /// Required fees for the transaction that was sent
        required_fees: Option<GasFees>,
    },
    /// A bundle transaction was mined
    TransactionMined {
        /// Transaction hash
        tx_hash: B256,
        /// Transaction nonce
        nonce: u64,
        /// Block number containing the transaction
        block_number: u64,
    },
    /// The latest transaction was dropped
    LatestTransactionDropped {
        /// Nonce of the dropped transaction
        nonce: u64,
    },
    /// A nonce was used by another transaction not tracked by this builder
    NonceUsedForOtherTransaction {
        /// The used nonce
        nonce: u64,
    },
    /// An operation was skipped in the bundle
    SkippedOp {
        /// Operation hash
        op_hash: B256,
        /// Reason for skipping
        reason: SkipReason,
    },
    /// An operation was rejected from the bundle and requested to be removed from the pool
    RejectedOp {
        /// Operation hash
        op_hash: B256,
        /// Reason for rejection
        reason: OpRejectionReason,
    },
}

/// Details of a bundle transaction
#[derive(Clone, Debug)]
pub struct BundleTxDetails {
    /// Transaction hash
    pub tx_hash: B256,
    /// The transaction
    pub tx: TransactionRequest,
    /// Operations included in the bundle
    pub ops: Arc<Vec<(Address, B256)>>,
}

/// Reason for skipping an operation in a bundle
#[derive(Clone, Debug)]
pub enum SkipReason {
    /// Operation accessed another sender account included earlier in the bundle
    AccessedOtherSender {
        /// The other sender whose account was accessed
        other_sender: Address,
    },
    /// Operation did not bid high enough gas fees for inclusion in the bundle
    InsufficientFees {
        /// Fees required for inclusion in the bundle
        required_fees: GasFees,
        /// Fees the operation bid
        actual_fees: GasFees,
    },
    /// Insufficient pre-verification gas for the operation at the given base fee
    InsufficientPreVerificationGas {
        /// Base fee used for the pre-verification gas calculation
        base_fee: u128,
        /// Fees the operation bid
        op_fees: GasFees,
        /// Pre-verification gas required at this base fee
        required_pvg: u128,
        /// Pre-verification gas the operation provided
        actual_pvg: u128,
    },
    /// Cost of this operation is greater than the max cost of the bundler sponsorship
    OverSponsorshipMaxCost {
        /// Maximum cost the bundler sponsorship covers
        max_cost: U256,
        /// Cost of the operation at the current gas price
        actual_cost: U256,
    },
    /// Bundle ran out of space by simulation gas limit to include the operation
    SimulationGasLimit,
    /// Bundle ran out of space by target gas limit to include the operation
    TargetGasLimit,
    /// Bundle ran out of space by max gas limit to include the operation
    MaxGasLimit,
    /// Bundle ran out of space by max bundle fee to include the operation
    OverMaxBundleFee,
    /// Expected storage conflict
    ExpectedStorageConflict(String),
    /// Expected storage limit reached
    ExpectedStorageLimit,
    /// Transaction size limit reached
    TransactionSizeLimit,
    /// UO uses an unsupported aggregator
    UnsupportedAggregator(Address),
    /// Operation only becomes valid after the timestamp of the block the bundle is built on
    NotValidAtBlockTimestamp {
        /// Time from which the operation is valid
        valid_after: Timestamp,
        /// Timestamp of the block the bundle is built on
        block_timestamp: Timestamp,
    },
    /// UO is in reservoir mode (bundled alone above the 2^24 transaction gas cap), but was
    /// offered alongside other ops
    ReservoirMode,
    /// Other reason, typically internal errors
    Other {
        /// Description of the reason
        reason: Arc<String>,
    },
}

/// Reason for rejecting an operation from a bundle
#[derive(Clone, Debug)]
pub enum OpRejectionReason {
    /// Operation failed its 2nd validation simulation attempt
    FailedRevalidation { error: SimulationError },
    /// Operation reverted during bundle formation simulation with message
    FailedInBundle { message: Arc<String> },
    /// Operation's storage slot condition was not met
    ConditionNotMet(ConditionNotMetReason),
    /// Current time is outside of the operation's valid time range
    InvalidTimeRange { valid_range: ValidTimeRange },
    /// Operation's bundler sponsorship has, or is about to, run out
    SponsorshipExpired { valid_until: Timestamp },
    /// Operation's EIP-7702 authorization tuple has a stale nonce and its
    /// sender is not delegated to the tuple's address
    StaleEip7702Auth { chain_nonce: u64, auth_nonce: u64 },
    /// Operation is in reservoir mode, and its paymaster now returns a postOp context, which its
    /// entry point version does not support in reservoir mode
    ReservoirModePostOp,
}

/// The entry point refuses an operation once `block.timestamp > validUntil`, and block
/// timestamps only go up, so this is when an operation can no longer be mined
fn has_expired_onchain(valid_until: Timestamp, block_timestamp: Timestamp) -> bool {
    valid_until < block_timestamp
}

/// Entry point reverts for an account's or paymaster's valid time range. They cover both
/// "expired" and "not due".
fn is_time_range_revert(message: &str) -> bool {
    message.starts_with("AA22") || message.starts_with("AA32")
}

impl OpRejectionReason {
    /// Converts to the reason passed to the pool when the op is removed.
    ///
    /// A time range failure is `InvalidTimeRange` (reported as expired) only when the
    /// op's onchain valid time range has ended at `block_timestamp`, the timestamp of the
    /// block the bundle is built on. An op that is not valid yet, has too little time
    /// left, or whose range is not known is still valid later or elsewhere, so it stays
    /// a plain rejection. `simulated_valid_until` is the end of the range from the op's
    /// latest simulation, if the builder has one.
    pub(crate) fn to_op_rejection(
        &self,
        block_timestamp: Timestamp,
        simulated_valid_until: Option<Timestamp>,
    ) -> OpRejection {
        match self {
            OpRejectionReason::FailedRevalidation { error } => {
                let kind = if let ViolationError::Violations(violations) = &error.violation_error
                    && let [SimulationViolation::InvalidTimeRange(valid_until, _)] =
                        violations.as_slice()
                    && has_expired_onchain(*valid_until, block_timestamp)
                {
                    OpRejectionKind::InvalidTimeRange
                } else {
                    OpRejectionKind::FailedRevalidation
                };
                OpRejection::new(kind, simulation_error_message(error))
            }
            OpRejectionReason::FailedInBundle { message } => {
                let kind = if is_time_range_revert(message)
                    && simulated_valid_until.is_some_and(|valid_until| {
                        has_expired_onchain(valid_until, block_timestamp)
                    }) {
                    OpRejectionKind::InvalidTimeRange
                } else {
                    OpRejectionKind::FailedInBundle
                };
                OpRejection::new(kind, message.as_str())
            }
            OpRejectionReason::ConditionNotMet(reason) => OpRejection::new(
                OpRejectionKind::ConditionNotMet,
                format!(
                    "storage slot {:?} of {:?} is {:?}, expected {:?}",
                    reason.slot, reason.address, reason.actual, reason.expected
                ),
            ),
            OpRejectionReason::SponsorshipExpired { valid_until } => OpRejection::new(
                OpRejectionKind::SponsorshipExpired,
                format!(
                    "bundler sponsorship is valid until {} (unix seconds), and the bundler needs \
                     at least {} seconds of validity left",
                    valid_until.seconds_since_epoch(),
                    TIME_RANGE_BUFFER.as_secs()
                ),
            ),
            OpRejectionReason::InvalidTimeRange { valid_range } => OpRejection::new(
                if has_expired_onchain(valid_range.valid_until, block_timestamp) {
                    OpRejectionKind::InvalidTimeRange
                } else {
                    OpRejectionKind::FailedRevalidation
                },
                format!(
                    "outside the time window in which it can be bundled: valid after {} until {} \
                     (unix seconds), and the bundler needs at least {} seconds of validity left",
                    valid_range.valid_after.seconds_since_epoch(),
                    valid_range.valid_until.seconds_since_epoch(),
                    TIME_RANGE_BUFFER.as_secs()
                ),
            ),
            OpRejectionReason::StaleEip7702Auth {
                chain_nonce,
                auth_nonce,
            } => OpRejection::new(
                OpRejectionKind::StaleEip7702Auth,
                format!(
                    "EIP-7702 authorization nonce {auth_nonce} does not match account nonce {chain_nonce}"
                ),
            ),
            OpRejectionReason::ReservoirModePostOp => OpRejection::new(
                OpRejectionKind::FailedRevalidation,
                "the paymaster now returns a postOp context, which reservoir mode does not \
                 support on this entry point version",
            ),
        }
    }
}

fn simulation_error_message(error: &SimulationError) -> String {
    match &error.violation_error {
        ViolationError::Violations(violations) => violations
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("; "),
        ViolationError::Other(error) => error.to_string(),
    }
}

/// Reason for a condition not being met
#[derive(Clone, Debug)]
pub struct ConditionNotMetReason {
    pub address: Address,
    pub slot: B256,
    pub expected: B256,
    pub actual: B256,
}

impl Display for BuilderEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            BuilderEventKind::FormedBundle {
                tx_details,
                nonce,
                fee_increase_count,
                required_fees,
            } => {
                let required_max_fee_per_gas =
                    strs::to_string_or(required_fees.map(|fees| fees.max_fee_per_gas), "(default)");
                let required_max_priority_fee_per_gas = strs::to_string_or(
                    required_fees.map(|fees| fees.max_priority_fee_per_gas),
                    "(default)",
                );
                match tx_details {
                    Some(tx_details) => {
                        let op_hashes = tx_details
                            .ops
                            .iter()
                            .map(|(sender, hash)| format!("(sender: {sender:?} hash: {hash:?})"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        write!(
                            f,
                            concat!(
                                "Bundle transaction sent!",
                                "    Builder tag: {}",
                                "    Transaction hash: {:?}",
                                "    Nonce: {}",
                                "    Fee increases: {}",
                                "    Required maxFeePerGas: {}",
                                "    Required maxPriorityFeePerGas: {}",
                                "    Ops: {}",
                            ),
                            self.tag,
                            tx_details.tx_hash,
                            nonce,
                            fee_increase_count,
                            required_max_fee_per_gas,
                            required_max_priority_fee_per_gas,
                            op_hashes,
                        )
                    }
                    None => write!(
                        f,
                        concat!(
                            "Bundle was empty.",
                            "    Builder tag: {}",
                            "    Nonce: {}",
                            "    Fee increases: {}",
                            "    Required maxFeePerGas: {}",
                            "    Required maxPriorityFeePerGas: {}",
                        ),
                        self.tag,
                        nonce,
                        fee_increase_count,
                        required_max_fee_per_gas,
                        required_max_priority_fee_per_gas
                    ),
                }
            }
            BuilderEventKind::TransactionMined {
                tx_hash,
                nonce,
                block_number,
            } => write!(
                f,
                concat!(
                    "Transaction mined!",
                    "    Builder tag: {}",
                    "    Transaction hash: {:?}",
                    "    Nonce: {}",
                    "    Block number: {}",
                ),
                self.tag, tx_hash, nonce, block_number,
            ),
            BuilderEventKind::LatestTransactionDropped { nonce } => {
                write!(
                    f,
                    "Latest transaction dropped. Higher fees are needed.   Builder tag: {}    Nonce: {nonce}",
                    self.tag
                )
            }
            BuilderEventKind::NonceUsedForOtherTransaction { nonce } => {
                write!(
                    f,
                    "Transaction failed because nonce was used by another transaction outside of this Rundler.   Builder tag: {}    Nonce: {nonce}",
                    self.tag
                )
            }
            BuilderEventKind::SkippedOp { op_hash, reason } => {
                write!(
                    f,
                    "Op skipped in bundle (but remains in pool).   Builder tag: {}    Op hash: {op_hash:?}    Reason: {reason:?}",
                    self.tag
                )
            }
            BuilderEventKind::RejectedOp { op_hash, reason } => {
                write!(
                    f,
                    "Op rejected from bundle and removed from pool.   Builder tag: {}    Op hash: {op_hash:?}    Reason: {reason:?}",
                    self.tag
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use rundler_types::ValidationRevert;

    use super::*;

    static BLOCK_TIMESTAMP: LazyLock<Timestamp> = LazyLock::new(|| Timestamp::new(1_000));
    // `block.timestamp > validUntil` is what the entry point refuses
    static ENDED: LazyLock<Timestamp> = LazyLock::new(|| Timestamp::new(999));
    // Long past by the wall clock, but not behind the chain, so not expired
    static NOT_ENDED: LazyLock<Timestamp> = LazyLock::new(|| Timestamp::new(1_000));

    #[test]
    fn revalidation_is_expired_only_when_the_time_range_has_ended_onchain() {
        let ended = SimulationViolation::InvalidTimeRange(*ENDED, Timestamp::MIN);
        // too little time left for the bundler, or not valid yet
        let not_ended = SimulationViolation::InvalidTimeRange(*NOT_ENDED, Timestamp::MIN);
        let not_due = SimulationViolation::InvalidTimeRange(Timestamp::MAX, Timestamp::MAX);

        for (violations, expected_kind) in [
            (vec![ended.clone()], OpRejectionKind::InvalidTimeRange),
            (vec![not_ended], OpRejectionKind::FailedRevalidation),
            (vec![not_due], OpRejectionKind::FailedRevalidation),
            (
                vec![ended, SimulationViolation::InvalidSignature],
                OpRejectionKind::FailedRevalidation,
            ),
        ] {
            let reason = OpRejectionReason::FailedRevalidation {
                error: SimulationError::from(ViolationError::Violations(violations)),
            };
            assert_eq!(
                reason.to_op_rejection(*BLOCK_TIMESTAMP, None).kind,
                expected_kind
            );
        }
    }

    #[test]
    fn time_range_filter_is_expired_only_when_the_time_range_has_ended_onchain() {
        for (valid_range, expected_kind) in [
            (
                ValidTimeRange::new(Timestamp::MIN, *ENDED),
                OpRejectionKind::InvalidTimeRange,
            ),
            (
                ValidTimeRange::new(Timestamp::MIN, *NOT_ENDED),
                OpRejectionKind::FailedRevalidation,
            ),
            (
                ValidTimeRange::new(Timestamp::MAX, Timestamp::MAX),
                OpRejectionKind::FailedRevalidation,
            ),
        ] {
            let reason = OpRejectionReason::InvalidTimeRange { valid_range };
            assert_eq!(
                reason.to_op_rejection(*BLOCK_TIMESTAMP, None).kind,
                expected_kind
            );
        }
    }

    #[test]
    fn time_range_revert_in_bundle_is_expired_only_with_a_known_ended_range() {
        for message in [
            "AA22 expired or not due",
            "AA32 paymaster expired or not due",
        ] {
            for (simulated_valid_until, expected_kind) in [
                (Some(*ENDED), OpRejectionKind::InvalidTimeRange),
                (Some(*NOT_ENDED), OpRejectionKind::FailedInBundle),
                (None, OpRejectionKind::FailedInBundle),
            ] {
                let rejection = OpRejectionReason::FailedInBundle {
                    message: Arc::new(message.to_string()),
                }
                .to_op_rejection(*BLOCK_TIMESTAMP, simulated_valid_until);
                assert_eq!(rejection.kind, expected_kind);
                assert_eq!(rejection.message, message);
            }
        }
    }

    #[test]
    fn other_reverts_in_bundle_are_never_expired() {
        // the v0.9 block range reverts are not disambiguated: the builder does not
        // know the op's valid block range
        for message in [
            "AA27 outside valid block range",
            "AA37 paymaster inval block range",
            "AA21 didn't pay prefund",
        ] {
            let rejection = OpRejectionReason::FailedInBundle {
                message: Arc::new(message.to_string()),
            }
            .to_op_rejection(*BLOCK_TIMESTAMP, Some(*ENDED));
            assert_eq!(rejection.kind, OpRejectionKind::FailedInBundle);
        }
    }

    #[test]
    fn sponsorship_expiry_is_not_an_onchain_expiry() {
        let rejection = OpRejectionReason::SponsorshipExpired {
            valid_until: *ENDED,
        }
        .to_op_rejection(*BLOCK_TIMESTAMP, Some(*ENDED));
        assert_eq!(rejection.kind, OpRejectionKind::SponsorshipExpired);
        assert!(rejection.message.starts_with("bundler sponsorship"));
    }

    #[test]
    fn nothing_is_expired_before_the_block_timestamp_is_known() {
        let reason = OpRejectionReason::InvalidTimeRange {
            valid_range: ValidTimeRange::new(Timestamp::MIN, Timestamp::MIN),
        };
        assert_eq!(
            reason.to_op_rejection(Timestamp::MIN, None).kind,
            OpRejectionKind::FailedRevalidation
        );
    }

    #[test]
    fn revalidation_rejection_keeps_entry_point_revert_text() {
        let reason = OpRejectionReason::FailedRevalidation {
            error: SimulationError {
                violation_error: ViolationError::Violations(vec![
                    SimulationViolation::ValidationRevert(ValidationRevert::EntryPoint(
                        "AA21 didn't pay prefund".to_string(),
                    )),
                ]),
                entity_infos: None,
            },
        };
        let rejection = reason.to_op_rejection(*BLOCK_TIMESTAMP, None);
        assert_eq!(rejection.kind, OpRejectionKind::FailedRevalidation);
        assert!(
            rejection.message.contains("AA21 didn't pay prefund"),
            "{}",
            rejection.message
        );
    }
}

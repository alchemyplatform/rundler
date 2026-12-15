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

use std::{fmt::Display, time::Duration};

use alloy_primitives::{Address, B256};
use rundler_types::{
    Entity, EntityType, Timestamp, UserOperation, UserOperationVariant,
    pool::{DropReasonCode, OpRejection, OpRejectionKind},
};
use rundler_utils::strs;

use crate::mempool::OperationOrigin;

/// Event type for the pool
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum OpPoolEvent {
    /// An operation was received and added to the pool
    ReceivedOp {
        /// Operation hash
        op_hash: B256,
        /// The full operation
        op: UserOperationVariant,
        /// Block number the operation was added to the pool
        block_number: u64,
        /// Operation origin
        origin: OperationOrigin,
        /// Operation valid after timestamp
        valid_after: Timestamp,
        /// Operation valid until timestamp
        valid_until: Timestamp,
        /// Operation entities
        entities: EntitySummary,
    },
    /// An operation was removed from the pool
    RemovedOp {
        /// Operation hash
        op_hash: B256,
        /// Removal reason
        reason: OpRemovalReason,
    },
    /// An operation was put back in the pool because the block that mined it was reorged out
    RestoredOp {
        /// Operation hash
        op_hash: B256,
    },
    /// An operation was marked as a poison-UO suspect
    MarkedSuspect {
        /// Operation hash
        op_hash: B256,
        /// What triggered the suspicion
        trigger: SuspectTrigger,
    },
    /// A suspect operation was cleared by a successful submission
    SuspectCleared {
        /// Operation hash
        op_hash: B256,
    },
    /// All operations for an entity were removed from the pool
    RemovedEntity {
        /// The removed entity
        entity: Entity,
    },
    /// An Entity was throttled
    ThrottledEntity {
        /// The throttled entity
        entity: Entity,
    },
    /// DA data was updated for an operation
    UpdatedDAData {
        /// The operation hash
        op_hash: B256,
        /// The DA data
        eligible: bool,
        /// The required pre_verification_gas
        required_pvg: u128,
        /// The actual pre_verification_gas
        actual_pvg: u128,
    },
}

/// Summary of the entities associated with an operation
#[derive(Clone, Debug, Default)]
pub struct EntitySummary {
    /// Sender entity status
    pub sender: EntityStatus,
    /// Factory entity status, if any
    pub factory: Option<EntityStatus>,
    /// Paymaster entity status, if any
    pub paymaster: Option<EntityStatus>,
    /// Aggregator entity status, if any
    pub aggregator: Option<EntityStatus>,
}

/// Status of an entity
#[derive(Clone, Debug, Default)]
pub struct EntityStatus {
    /// Address of the entity
    pub address: Address,
    /// Entity reputation
    pub reputation: EntityReputation,
}

/// Reputation of an entity
#[derive(Clone, Debug, Default)]
pub enum EntityReputation {
    #[default]
    Ok,
    ThrottledButOk,
    ThrottledAndRejected,
    Banned,
}

/// Reason an operation was removed from the pool
#[derive(Clone, Debug, PartialEq)]
pub enum OpRemovalReason {
    /// Removal was requested without a reason, for example by a builder that
    /// predates rejection reasons
    Requested,
    /// Removal was requested by the operation's sender via `remove_op_by_id`
    Cancelled,
    /// A bundle builder rejected the operation
    Rejected {
        /// Why the builder rejected the operation
        rejection: OpRejection,
    },
    /// Op was mined
    Mined {
        /// Mined at block number
        block_number: u64,
        /// Mined at block hash
        block_hash: B256,
        /// Mined in transaction hash
        tx_hash: B256,
    },
    /// Op was associated with a throttled entity and was removed
    /// because it was too old
    ThrottledAndOld {
        /// Op added at block number
        added_at_block_number: u64,
        /// Op removed at block number
        current_block_number: u64,
    },
    /// Op was removed because an associated entity had all of its
    /// ops removed
    EntityRemoved {
        /// The removed entity
        entity: Entity,
    },
    /// Op was removed because an associated entity was throttled
    EntityThrottled {
        /// The throttled entity
        entity: Entity,
    },
    /// Op was removed because it expired
    Expired {
        /// Op was valid until this timestamp
        valid_until: Timestamp,
    },
    /// Op was removed because its bundler sponsorship expired. Unlike `Expired`, only
    /// the bundler enforces this.
    SponsorshipExpired {
        /// Time until which the sponsorship was valid
        valid_until: Timestamp,
    },
    /// Op was removed because it stayed in the pool longer than the configured maximum
    ExceededMaxTimeInPool {
        /// The configured maximum
        max_time_in_pool: Duration,
    },
    PoolSizeExceeded,
    /// Op was replaced by another operation with higher fees
    Replaced {
        /// Hash of the new operation that replaced this one
        replaced_by: B256,
    },
    /// Op was removed because another operation with the same sender and
    /// nonce was mined, typically the op it replaced, from a bundle that was
    /// already broadcast
    SameNonceMined {
        /// Hash of the mined operation
        mined_hash: B256,
    },
    /// Op was removed because the provider terminally rejected its
    /// single-operation bundle
    TerminalRpcError,
    /// Op was removed because, while isolated as a suspect, it repeatedly
    /// failed submission with non-terminal RPC errors
    RepeatedNonTerminalRpcFailure,
}

/// Public view of a non-mined removal, see [`OpRemovalReason::drop_reason`]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DropReason {
    pub(crate) code: DropReasonCode,
    pub(crate) message: Option<String>,
    pub(crate) replaced_by: Option<B256>,
}

impl OpRemovalReason {
    /// Maps the removal to its public drop reason. Returns `None` for `Mined`,
    /// which is not a drop.
    pub(crate) fn drop_reason(&self) -> Option<DropReason> {
        let (code, message, replaced_by) = match self {
            OpRemovalReason::Mined { .. } => return None,
            OpRemovalReason::Requested => (DropReasonCode::Other, None, None),
            OpRemovalReason::Cancelled => (
                DropReasonCode::Cancelled,
                Some("dropped on request".to_string()),
                None,
            ),
            OpRemovalReason::Rejected { rejection } => {
                let code = match rejection.kind {
                    OpRejectionKind::FailedRevalidation | OpRejectionKind::FailedInBundle => {
                        DropReasonCode::Rejected
                    }
                    OpRejectionKind::InvalidTimeRange => DropReasonCode::Expired,
                    OpRejectionKind::ConditionNotMet => DropReasonCode::ConditionNotMet,
                    OpRejectionKind::StaleEip7702Auth => DropReasonCode::StaleAuthorization,
                    OpRejectionKind::SponsorshipExpired => DropReasonCode::Other,
                };
                (code, Some(rejection.message.clone()), None)
            }
            OpRemovalReason::ThrottledAndOld { .. } => (
                DropReasonCode::EntityThrottled,
                Some("uses a throttled entity and was too old".to_string()),
                None,
            ),
            OpRemovalReason::EntityRemoved { entity } => (
                DropReasonCode::EntityThrottled,
                Some(format!(
                    "all operations using {} were removed",
                    entity.describe()
                )),
                None,
            ),
            OpRemovalReason::EntityThrottled { entity } => (
                DropReasonCode::EntityThrottled,
                Some(format!("{} was throttled", entity.describe())),
                None,
            ),
            OpRemovalReason::Expired { valid_until } => (
                DropReasonCode::Expired,
                Some(format!(
                    "expired at unix time {}",
                    valid_until.seconds_since_epoch()
                )),
                None,
            ),
            OpRemovalReason::SponsorshipExpired { valid_until } => (
                DropReasonCode::Other,
                Some(format!(
                    "bundler sponsorship expired at unix time {}",
                    valid_until.seconds_since_epoch()
                )),
                None,
            ),
            OpRemovalReason::ExceededMaxTimeInPool { max_time_in_pool } => (
                DropReasonCode::Expired,
                Some(format!(
                    "stayed in the mempool longer than its maximum of {} seconds",
                    max_time_in_pool.as_secs()
                )),
                None,
            ),
            OpRemovalReason::PoolSizeExceeded => (
                DropReasonCode::PoolFull,
                Some("evicted because the pool reached its size limit".to_string()),
                None,
            ),
            OpRemovalReason::Replaced { replaced_by } => (
                DropReasonCode::Replaced,
                Some("replaced by an operation with higher fees".to_string()),
                Some(*replaced_by),
            ),
            OpRemovalReason::SameNonceMined { mined_hash } => (
                DropReasonCode::Replaced,
                Some("another operation with the same sender and nonce was mined".to_string()),
                Some(*mined_hash),
            ),
            OpRemovalReason::TerminalRpcError => (
                DropReasonCode::SubmissionFailed,
                Some("the node rejected a bundle containing only this operation".to_string()),
                None,
            ),
            OpRemovalReason::RepeatedNonTerminalRpcFailure => (
                DropReasonCode::SubmissionFailed,
                Some("bundle submission repeatedly failed".to_string()),
                None,
            ),
        };
        Some(DropReason {
            code,
            message,
            replaced_by,
        })
    }
}

/// What triggered a UO being marked suspect. See
/// `docs/designs/poison-user-operations.md`.
#[derive(Clone, Copy, Debug)]
pub enum SuspectTrigger {
    /// An ambiguous multi-UO failure (unattributed mined revert or terminal
    /// RPC error on a bundle of more than one op) forced suspicion
    /// immediately.
    MultiOpFailure,
    /// The non-terminal RPC failure counter reached the suspect threshold.
    Threshold,
}

impl EntitySummary {
    pub fn set_status(&mut self, kind: EntityType, status: EntityStatus) {
        match kind {
            EntityType::Account => self.sender = status,
            EntityType::Paymaster => self.paymaster = Some(status),
            EntityType::Aggregator => self.aggregator = Some(status),
            EntityType::Factory => self.factory = Some(status),
        };
    }
}

impl Display for OpPoolEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpPoolEvent::ReceivedOp {
                op,
                op_hash,
                entities,
                ..
            } => {
                write!(
                    f,
                    concat!(
                        "Pool accepted op.",
                        "    Op hash: {:?}",
                        "{}",
                        "{}",
                        "{}",
                        "{}",
                        "    maxFeePerGas: {}",
                        "    maxPriorityFeePerGas: {}"
                    ),
                    op_hash,
                    format_entity_status("Sender", Some(&entities.sender)),
                    format_entity_status("Factory", entities.factory.as_ref()),
                    format_entity_status("Paymaster", entities.paymaster.as_ref()),
                    format_entity_status("Aggregator", entities.aggregator.as_ref()),
                    op.max_fee_per_gas(),
                    op.max_priority_fee_per_gas(),
                )
            }
            OpPoolEvent::RemovedOp { op_hash, reason } => {
                write!(f, "Removed op from pool.    Op hash: {:?}", op_hash)?;
                match reason {
                    OpRemovalReason::Rejected { rejection } => {
                        // Revert strings can contain line breaks; keep the log entry on one line
                        write!(
                            f,
                            "    Reason: Rejected {{ {}: {} }}",
                            rejection.kind,
                            rejection.message.escape_debug()
                        )
                    }
                    OpRemovalReason::Replaced { replaced_by } => {
                        write!(
                            f,
                            "    Reason: Replaced {{ replaced_by: {:?} }}",
                            replaced_by
                        )
                    }
                    _ => write!(f, "    Reason: {:?}", reason),
                }
            }
            OpPoolEvent::RestoredOp { op_hash } => {
                write!(
                    f,
                    "Restored op to pool after reorg.    Op hash: {:?}",
                    op_hash
                )
            }
            OpPoolEvent::MarkedSuspect { op_hash, trigger } => {
                write!(
                    f,
                    "Marked op as poison UO suspect.    Op hash: {:?}    Trigger: {:?}",
                    op_hash, trigger
                )
            }
            OpPoolEvent::SuspectCleared { op_hash } => {
                write!(
                    f,
                    "Cleared poison UO suspect status.    Op hash: {:?}",
                    op_hash
                )
            }
            OpPoolEvent::RemovedEntity { entity } => {
                write!(
                    f,
                    concat!("Removed entity from pool.", "    Entity: {}",),
                    entity,
                )
            }
            OpPoolEvent::ThrottledEntity { entity } => {
                write!(f, concat!("Throttled entity.", "    Entity: {}",), entity,)
            }
            OpPoolEvent::UpdatedDAData {
                op_hash,
                eligible,
                required_pvg,
                actual_pvg,
            } => {
                write!(
                    f,
                    concat!(
                        "Updated DA data for op: ",
                        "Hash: {:?} ",
                        "Eligible: {} ",
                        "Required PVG: {} ",
                        "Actual PVG: {}",
                    ),
                    op_hash, eligible, required_pvg, actual_pvg,
                )
            }
        }
    }
}

fn format_entity_status(name: &str, status: Option<&EntityStatus>) -> String {
    strs::to_string_or_empty(status.map(|status| format!("    {name}: {:?}", status.address)))
}

#[cfg(test)]
mod tests {
    use rundler_types::pool::{OpRejection, OpRejectionKind};

    use super::*;

    /// Only the bundler enforces a sponsorship's expiry, so it must not look like an
    /// onchain expiry, which is final
    #[test]
    fn sponsorship_expiry_is_not_reported_as_expired() {
        let valid_until = Timestamp::new(100);
        let onchain = OpRemovalReason::Expired { valid_until }
            .drop_reason()
            .unwrap();
        assert_eq!(onchain.code, DropReasonCode::Expired);

        let sponsorship = OpRemovalReason::SponsorshipExpired { valid_until }
            .drop_reason()
            .unwrap();
        assert_eq!(sponsorship.code, DropReasonCode::Other);
        assert_eq!(
            sponsorship.message.as_deref(),
            Some("bundler sponsorship expired at unix time 100")
        );
    }

    #[test]
    fn rejected_reason_logged_on_one_line() {
        let event = OpPoolEvent::RemovedOp {
            op_hash: B256::ZERO,
            reason: OpRemovalReason::Rejected {
                rejection: OpRejection::new(OpRejectionKind::FailedInBundle, "line one\nline two"),
            },
        };
        let line = event.to_string();
        assert!(!line.contains('\n'), "{line}");
        assert!(line.contains(r"line one\nline two"), "{line}");
    }
}

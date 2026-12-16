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
    Entity, EntityType, Timestamp, UserOperation, UserOperationVariant, pool::DropReasonCode,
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
    /// An operation was put back in the pool because the block that mined it was reorged out
    RestoredOp {
        /// Operation hash
        op_hash: B256,
    },
    /// An operation was removed from the pool
    RemovedOp {
        /// Operation hash
        op_hash: B256,
        /// Removal reason
        reason: OpRemovalReason,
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
    /// Removal was requested
    Requested,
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
    /// Op was removed because the valid time range it had when it was admitted ended
    Expired {
        /// Op was valid until this timestamp
        valid_until: Timestamp,
    },
    /// Op was removed because its bundler sponsorship expired. Only the bundler
    /// enforces this.
    SponsorshipExpired {
        /// Time until which the sponsorship was valid
        valid_until: Timestamp,
        /// Whether the op was ever in a bundle that was sent
        sent_in_bundle: bool,
    },
    /// Op was removed because it stayed in the pool longer than the configured maximum
    ExceededMaxTimeInPool {
        /// The configured maximum
        max_time_in_pool: Duration,
    },
    /// Op was removed because another operation with the same sender and
    /// nonce was mined, typically the op it replaced, from a bundle that was
    /// already broadcast
    SameNonceMined {
        /// Hash of the mined operation
        mined_hash: B256,
    },
    PoolSizeExceeded,
    /// Op was replaced by another operation with higher fees
    Replaced {
        /// Hash of the new operation that replaced this one
        replaced_by: B256,
        /// Whether the replaced op was ever in a bundle that was sent
        sent_in_bundle: bool,
    },
    /// Op was removed for an operation with higher fees, which the pool then evicted
    /// to stay within its size limit
    ReplacementDiscarded {
        /// Hash of the evicted operation
        replaced_by: B256,
    },
    /// Op was removed because the provider terminally rejected its
    /// single-operation bundle
    TerminalRpcError,
    /// Op was removed because, while isolated as a suspect, it repeatedly
    /// failed submission with non-terminal RPC errors
    RepeatedNonTerminalRpcFailure,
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

/// Public view of a removal, see [`OpRemovalReason::drop_reason`]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DropReason {
    pub(crate) code: DropReasonCode,
    pub(crate) message: String,
    pub(crate) replaced_by: Option<B256>,
    pub(crate) expired_at: Option<u64>,
}

impl OpRemovalReason {
    /// Maps the removal to the drop reason callers are told, if any.
    ///
    /// A caller may act on a reason, for example resend an operation it believes is dead,
    /// so only removals that cannot be misleading have one:
    /// - Removals the chain enforces (`Expired`, `SameNonceMined`).
    /// - `Replaced` and `SponsorshipExpired`, which only this bundler enforces, unless
    ///   the operation was ever in a bundle that was sent. That bundle can still be
    ///   mined, with the operation in it.
    ///
    /// Every other removal has no drop reason.
    pub(crate) fn drop_reason(&self) -> Option<DropReason> {
        let (code, message, replaced_by, expired_at) = match self {
            OpRemovalReason::Expired { valid_until } => (
                DropReasonCode::ExpiredOnChain,
                "valid time range ended",
                None,
                Some(valid_until.seconds_since_epoch()),
            ),
            OpRemovalReason::SameNonceMined { mined_hash } => (
                DropReasonCode::Replaced,
                "another operation with the same sender and nonce was mined",
                Some(*mined_hash),
                None,
            ),
            OpRemovalReason::Replaced {
                replaced_by,
                sent_in_bundle: false,
            } => (
                DropReasonCode::Replaced,
                "replaced by an operation with higher fees",
                Some(*replaced_by),
                None,
            ),
            OpRemovalReason::SponsorshipExpired {
                valid_until,
                sent_in_bundle: false,
            } => (
                DropReasonCode::ExpiredOffChain,
                "bundler sponsorship expired",
                None,
                Some(valid_until.seconds_since_epoch()),
            ),
            OpRemovalReason::Replaced { .. }
            | OpRemovalReason::SponsorshipExpired { .. }
            | OpRemovalReason::Requested
            | OpRemovalReason::Mined { .. }
            | OpRemovalReason::ThrottledAndOld { .. }
            | OpRemovalReason::EntityRemoved { .. }
            | OpRemovalReason::EntityThrottled { .. }
            | OpRemovalReason::ExceededMaxTimeInPool { .. }
            | OpRemovalReason::PoolSizeExceeded
            | OpRemovalReason::ReplacementDiscarded { .. }
            | OpRemovalReason::TerminalRpcError
            | OpRemovalReason::RepeatedNonTerminalRpcFailure => return None,
        };
        Some(DropReason {
            code,
            message: message.to_string(),
            replaced_by,
            expired_at,
        })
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
            OpPoolEvent::RestoredOp { op_hash } => {
                write!(
                    f,
                    "Restored op to pool after reorg.    Op hash: {:?}",
                    op_hash
                )
            }
            OpPoolEvent::RemovedOp { op_hash, reason } => {
                write!(f, "Removed op from pool.    Op hash: {:?}", op_hash)?;
                match reason {
                    OpRemovalReason::Replaced { replaced_by, .. } => {
                        write!(
                            f,
                            "    Reason: Replaced {{ replaced_by: {:?} }}",
                            replaced_by
                        )
                    }
                    _ => write!(f, "    Reason: {:?}", reason),
                }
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
    use super::*;

    const VALID_UNTIL: u64 = 100;

    fn code(reason: OpRemovalReason) -> Option<DropReasonCode> {
        reason.drop_reason().map(|r| r.code)
    }

    #[test]
    fn chain_enforced_removals_always_have_a_drop_reason() {
        let expired = OpRemovalReason::Expired {
            valid_until: Timestamp::new(VALID_UNTIL),
        }
        .drop_reason()
        .unwrap();
        assert_eq!(expired.code, DropReasonCode::ExpiredOnChain);
        assert_eq!(expired.replaced_by, None);
        assert_eq!(expired.expired_at, Some(VALID_UNTIL));

        let mined_hash = B256::repeat_byte(1);
        let same_nonce = OpRemovalReason::SameNonceMined { mined_hash }
            .drop_reason()
            .unwrap();
        assert_eq!(same_nonce.code, DropReasonCode::Replaced);
        assert_eq!(same_nonce.replaced_by, Some(mined_hash));
        assert_eq!(same_nonce.expired_at, None);
    }

    /// An op that was in a sent bundle can still be mined by it, so the bundler does
    /// not say it was dropped
    #[test]
    fn bundler_enforced_removals_have_a_drop_reason_unless_the_op_was_sent() {
        let replaced_by = B256::repeat_byte(2);
        let replaced = OpRemovalReason::Replaced {
            replaced_by,
            sent_in_bundle: false,
        }
        .drop_reason()
        .unwrap();
        assert_eq!(replaced.code, DropReasonCode::Replaced);
        assert_eq!(replaced.replaced_by, Some(replaced_by));
        assert_eq!(replaced.expired_at, None);
        assert_eq!(
            code(OpRemovalReason::Replaced {
                replaced_by,
                sent_in_bundle: true,
            }),
            None
        );

        let valid_until = Timestamp::new(VALID_UNTIL);
        let sponsorship = OpRemovalReason::SponsorshipExpired {
            valid_until,
            sent_in_bundle: false,
        }
        .drop_reason()
        .unwrap();
        assert_eq!(sponsorship.code, DropReasonCode::ExpiredOffChain);
        assert_eq!(sponsorship.message, "bundler sponsorship expired");
        assert_eq!(sponsorship.expired_at, Some(VALID_UNTIL));
        assert_eq!(
            code(OpRemovalReason::SponsorshipExpired {
                valid_until,
                sent_in_bundle: true,
            }),
            None
        );
    }

    #[test]
    fn other_removals_have_no_drop_reason() {
        let entity = Entity::paymaster(Address::ZERO);
        for reason in [
            OpRemovalReason::Requested,
            OpRemovalReason::Mined {
                block_number: 1,
                block_hash: B256::ZERO,
                tx_hash: B256::ZERO,
            },
            OpRemovalReason::ThrottledAndOld {
                added_at_block_number: 1,
                current_block_number: 2,
            },
            OpRemovalReason::EntityRemoved { entity },
            OpRemovalReason::EntityThrottled { entity },
            OpRemovalReason::ExceededMaxTimeInPool {
                max_time_in_pool: Duration::from_secs(1),
            },
            OpRemovalReason::PoolSizeExceeded,
            OpRemovalReason::ReplacementDiscarded {
                replaced_by: B256::ZERO,
            },
            OpRemovalReason::TerminalRpcError,
            OpRemovalReason::RepeatedNonTerminalRpcFailure,
        ] {
            assert_eq!(code(reason.clone()), None, "{reason:?}");
        }
    }
}

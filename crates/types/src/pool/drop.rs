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

use alloy_primitives::{Address, B256};
use serde::{Deserialize, Serialize};

/// Longest rejection message kept, in bytes. Revert data can be arbitrarily long.
pub const MAX_REJECTION_MESSAGE_LEN: usize = 1024;

/// Kind of rejection when a bundle builder rejects an operation
#[derive(Clone, Copy, Debug, PartialEq, Eq, parse_display::Display)]
pub enum OpRejectionKind {
    /// Operation failed its second validation simulation
    FailedRevalidation,
    /// Operation reverted during bundle simulation
    FailedInBundle,
    /// Operation's storage slot condition was not met
    ConditionNotMet,
    /// Current time is outside of the operation's valid time range
    InvalidTimeRange,
    /// Operation's EIP-7702 authorization has a stale nonce
    StaleEip7702Auth,
}

impl OpRejectionKind {
    /// Kind for an operation that failed in a bundle with the given entry point revert
    /// message. `AA22`/`AA32` (account/paymaster expired or not due) and, on v0.9,
    /// `AA27`/`AA37` (outside the valid block range) are validity window failures rather
    /// than reverts.
    pub fn for_entry_point_revert(message: &str) -> Self {
        if ["AA22", "AA27", "AA32", "AA37"]
            .iter()
            .any(|code| message.starts_with(code))
        {
            OpRejectionKind::InvalidTimeRange
        } else {
            OpRejectionKind::FailedInBundle
        }
    }
}

/// Why a bundle builder rejected an operation
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpRejection {
    /// Kind of rejection
    pub kind: OpRejectionKind,
    /// Human-readable message, including the entry point revert reason when there is one
    pub message: String,
}

impl OpRejection {
    /// Create a new rejection, truncating the message to `MAX_REJECTION_MESSAGE_LEN` bytes
    pub fn new(kind: OpRejectionKind, message: impl Into<String>) -> Self {
        let mut message = message.into();
        if message.len() > MAX_REJECTION_MESSAGE_LEN {
            let mut end = MAX_REJECTION_MESSAGE_LEN;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            // A new string rather than `truncate`, which would keep the full allocation
            message = message[..end].to_string();
        }
        Self { kind, message }
    }
}

impl std::fmt::Display for OpRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

/// An operation to remove from the pool, with the builder's rejection reason if it has one
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpToRemove {
    /// Operation hash
    pub hash: B256,
    /// Rejection reason. `None` removes the operation as a plain request.
    pub rejection: Option<OpRejection>,
}

impl OpToRemove {
    /// Remove an operation because the builder rejected it
    pub fn rejected(hash: B256, rejection: OpRejection) -> Self {
        Self {
            hash,
            rejection: Some(rejection),
        }
    }
}

impl From<B256> for OpToRemove {
    fn from(hash: B256) -> Self {
        Self {
            hash,
            rejection: None,
        }
    }
}

/// Stable public code for why an operation was dropped from the pool without being mined
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DropReasonCode {
    /// Replaced by an operation with the same sender and nonce and higher fees
    Replaced,
    /// The operation's valid time range ended, or it was in the pool too long
    Expired,
    /// The bundle builder rejected the operation, usually because it failed simulation
    Rejected,
    /// A storage slot condition the operation depends on was not met
    ConditionNotMet,
    /// The operation's EIP-7702 authorization went stale
    StaleAuthorization,
    /// An entity the operation uses was throttled or removed
    EntityThrottled,
    /// The pool reached its size limit and evicted the operation
    PoolFull,
    /// Bundle submission with the operation repeatedly failed or was rejected by the node
    SubmissionFailed,
    /// Dropped on request, for example by `rundler_dropLocalUserOperation`
    Cancelled,
    /// Any other reason. Unknown codes read from the store map here.
    #[serde(other)]
    Other,
}

/// Record of an operation that was dropped from the pool without being mined
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DroppedOp {
    /// Reason code
    pub code: DropReasonCode,
    /// Human-readable detail
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Hash of the operation that replaced this one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<B256>,
    /// Entry point of the operation
    pub entry_point: Address,
    /// Unix time in seconds when the drop was recorded
    pub dropped_at: u64,
    /// Latest block the pool had seen when the drop was recorded
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped_at_block: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_range_reverts_are_invalid_time_range() {
        assert_eq!(
            OpRejectionKind::for_entry_point_revert("AA22 expired or not due"),
            OpRejectionKind::InvalidTimeRange
        );
        assert_eq!(
            OpRejectionKind::for_entry_point_revert("AA32 paymaster expired or not due"),
            OpRejectionKind::InvalidTimeRange
        );
        assert_eq!(
            OpRejectionKind::for_entry_point_revert("AA27 outside valid block range"),
            OpRejectionKind::InvalidTimeRange
        );
        assert_eq!(
            OpRejectionKind::for_entry_point_revert("AA37 paymaster inval block range"),
            OpRejectionKind::InvalidTimeRange
        );
        assert_eq!(
            OpRejectionKind::for_entry_point_revert("AA21 didn't pay prefund"),
            OpRejectionKind::FailedInBundle
        );
    }

    #[test]
    fn rejection_message_truncated_on_char_boundary() {
        let long = "é".repeat(MAX_REJECTION_MESSAGE_LEN);
        let rejection = OpRejection::new(OpRejectionKind::FailedInBundle, long);
        assert!(rejection.message.len() <= MAX_REJECTION_MESSAGE_LEN);
        assert!(rejection.message.capacity() <= MAX_REJECTION_MESSAGE_LEN);
        assert!(rejection.message.chars().all(|c| c == 'é'));
    }

    #[test]
    fn dropped_op_unknown_code_reads_as_other() {
        let json = r#"{"code":"someFutureCode","entryPoint":"0x0000000000000000000000000000000000000000","droppedAt":1}"#;
        let op: DroppedOp = serde_json::from_str(json).unwrap();
        assert_eq!(op.code, DropReasonCode::Other);
        assert_eq!(op.message, None);
    }
}

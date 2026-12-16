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

/// Stable public code for why an operation was dropped from the pool without being mined
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DropReasonCode {
    /// Another operation with the same sender and nonce took its place: either one
    /// with higher fees replaced it in the pool, or one was mined
    Replaced,
    /// The operation's own valid time range has ended, so the chain rejects it
    ExpiredOnChain,
    /// A deadline only the bundler enforces has passed, such as a bundler
    /// sponsorship. The operation itself may still be valid.
    ExpiredOffChain,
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
    /// Unix time in seconds of the deadline that passed, for the expiry codes
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired_at: Option<u64>,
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
    fn codes_serialize_as_camel_case() {
        for (code, expected) in [
            (DropReasonCode::Replaced, "replaced"),
            (DropReasonCode::ExpiredOnChain, "expiredOnChain"),
            (DropReasonCode::ExpiredOffChain, "expiredOffChain"),
        ] {
            assert_eq!(serde_json::to_value(code).unwrap(), expected);
        }
    }

    /// A record under a retired name is unreadable, so it is served as no record
    #[test]
    fn retired_code_names_do_not_parse() {
        for name in ["expired", "sponsorshipExpired"] {
            assert!(serde_json::from_value::<DropReasonCode>(name.into()).is_err());
        }
    }
}

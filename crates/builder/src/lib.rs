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

#![warn(missing_docs, unreachable_pub, unused_crate_dependencies)]
#![deny(unused_must_use, rust_2018_idioms)]
#![doc(test(
    no_crate_inject,
    attr(deny(warnings, rust_2018_idioms), allow(dead_code, unused_variables))
))]
//! Bundle builder implementation for the Rundler.

use alloy_primitives::Address;

mod assigner;

mod bundle_metrics;
pub use bundle_metrics::{
    BUNDLE_OP_COUNT_BUCKETS, BUNDLE_OP_COUNT_HISTOGRAMS, BUNDLE_RATIO_BUCKETS,
    BUNDLE_RATIO_HISTOGRAMS,
};

mod bundle_proposer;
pub use bundle_proposer::BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT;
mod bundle_sender;
mod delegation_sender;

/// Key for looking up a proposer: (entrypoint address, filter_id)
pub(crate) type ProposerKey = (Address, Option<String>);

mod emit;
pub use emit::{BuilderEvent, BuilderEventKind, SkipReason};

mod sender;
pub use sender::{
    BloxrouteSenderArgs, FallbackSenderArgs, FlashbotsSenderArgs, PolygonPrivateArgs,
    RawSenderArgs, TransactionSenderArgs, TransactionSenderKind,
};

mod server;
pub use server::{LocalBuilderBuilder, LocalBuilderHandle, RemoteBuilderClient};

mod task;
pub use task::{
    Args as BuilderTaskArgs, BuilderSettings, BuilderTask, EntryPointBuilderSettings, WorkerLayout,
};

mod transaction_tracker;

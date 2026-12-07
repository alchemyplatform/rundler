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

use std::{fmt::Debug, time::Duration};

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolValue;

/// User operation permissions
mod permissions;
pub use permissions::{BundlerSponsorship, UserOperationPermissions};

mod pvg_state;
pub use pvg_state::{AuthorityState, PvgState};
use strum::{EnumCount, EnumString};

/// User Operation types for Entry Point v0.6
pub mod v0_6;
/// User Operation types for Entry Point v0.7
pub mod v0_7;

use crate::{Entity, aggregator::AggregatorCosts, authorization::Eip7702Auth, chain::ChainSpec};

/// A user op must be valid for at least this long into the future to be included.
pub const TIME_RANGE_BUFFER: Duration = Duration::from_secs(20);

/// Overhead for bytes required for each bundle
/// 4 bytes for function signature
/// 32 bytes for user op array offset
/// 32 bytes for beneficiary
/// 32 bytes for array count
/// On top of this offset there needs to be another 32 bytes for each
/// user operation in the bundle to store its offset within the array
pub const BUNDLE_BYTE_OVERHEAD: usize = 4 + 32 + 32 + 32;

/// Size of word that stores offset of user op location
/// within handleOps `ops` array
pub const USER_OP_OFFSET_WORD_SIZE: usize = 32;

/// Entry point ABI version
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd)]
pub enum EntryPointAbiVersion {
    /// Version 0.6
    V0_6,
    /// Version 0.7
    /// Same ABI for v0.8 and v0.9
    V0_7,
}

/// ERC-4337 Entry point version
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, EnumString, EnumCount)]
pub enum EntryPointVersion {
    /// Version 0.6
    #[strum(serialize = "v0.6", serialize = "v0.6.0")]
    V0_6,
    /// Version 0.7
    #[strum(serialize = "v0.7", serialize = "v0.7.0")]
    V0_7,
    /// Version 0.8
    #[strum(serialize = "v0.8", serialize = "v0.8.0")]
    V0_8,
    /// Version 0.9
    #[strum(serialize = "v0.9", serialize = "v0.9.0")]
    V0_9,
}

impl EntryPointVersion {
    /// Get the ABI version for the entry point version
    pub fn abi_version(&self) -> EntryPointAbiVersion {
        match self {
            EntryPointVersion::V0_6 => EntryPointAbiVersion::V0_6,
            EntryPointVersion::V0_7 | EntryPointVersion::V0_8 | EntryPointVersion::V0_9 => {
                EntryPointAbiVersion::V0_7
            }
        }
    }
}

/// Unique identifier for a user operation from a given sender
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UserOperationId {
    /// sender of user operation
    pub sender: Address,
    /// nonce of user operation
    pub nonce: U256,
}

/// User operation trait
pub trait UserOperation: Debug + Clone + Send + Sync + 'static {
    /// Optional gas type
    ///
    /// Associated type for the version of a user operation that has optional gas and fee fields
    type OptionalGas;

    /// Get the entry point version
    fn entry_point_version(&self) -> EntryPointVersion;

    /// Get the entry point address
    fn entry_point(&self) -> Address;

    /// Get the chain id
    fn chain_id(&self) -> u64;

    /*
     * Getters
     */

    /// Get the user operation sender address
    fn sender(&self) -> Address;

    /// Get the user operation nonce
    fn nonce(&self) -> U256;

    /// Get the user operation paymaster address, if any
    fn paymaster(&self) -> Option<Address>;

    /// Get the user operation factory address, if any
    fn factory(&self) -> Option<Address>;

    /// Get the user operation aggregator address, if any
    fn aggregator(&self) -> Option<Address>;

    /// Get the user operation calldata
    fn call_data(&self) -> &Bytes;

    /// Returns the call gas limit
    fn call_gas_limit(&self) -> u128;

    /// Returns the verification gas limit
    fn verification_gas_limit(&self) -> u128;

    /// Returns the max fee per gas
    fn max_fee_per_gas(&self) -> u128;

    /// Returns the max priority fee per gas
    fn max_priority_fee_per_gas(&self) -> u128;

    /// Returns the maximum cost, in wei, of this user operation
    fn max_gas_cost(&self) -> U256;

    /// Returns the gas price for this UO given the base fee
    fn gas_price(&self, base_fee: u128) -> u128 {
        self.max_fee_per_gas()
            .min(base_fee + self.max_priority_fee_per_gas())
    }

    /// Returns the signature of the user operation
    fn signature(&self) -> &Bytes;

    /// Return the authorization list of the UO. empty if it is not 7702 txn.
    fn authorization_tuple(&self) -> Option<&Eip7702Auth>;

    /*
     * Enhanced functions
     */

    /// Hash a user operation.
    ///
    /// The hash is used to uniquely identify a user operation in the entry point & chain.
    /// It does not include the signature field.
    fn hash(&self) -> B256;

    /// Get the user operation id
    fn id(&self) -> UserOperationId;

    /// Gets an iterator on all entities associated with this user operation
    fn entities(&'_ self) -> Vec<Entity>;

    /// Returns the heap size of the user operation
    fn heap_size(&self) -> usize;

    /// Returns the pre-verification gas
    fn pre_verification_gas(&self) -> u128;

    /// Get the static portion of the pre-verification gas for this user operation
    ///
    /// This does NOT include any shared gas costs for a bundle (i.e. intrinsic gas)
    fn static_pre_verification_gas(&self, chain_spec: &ChainSpec) -> u128;

    /// Returns the calldata floor gas limit
    fn calldata_floor_gas_limit(&self, chain_spec: &ChainSpec) -> u128;

    /// Abi encode size of the user operation
    fn abi_encoded_size(&self) -> usize;

    /// Calculate the size of the user operation in single UO bundle in bytes
    fn single_uo_bundle_size_bytes(&self) -> usize {
        self.abi_encoded_size() + BUNDLE_BYTE_OVERHEAD + USER_OP_OFFSET_WORD_SIZE
    }

    /// Transform the user operation for a given aggregator
    ///
    /// Updates:
    /// 1) Replaces the signature
    /// 2) Modifies the PVG calculations based on the aggregator costs
    /// 3) Updates any internally cached values
    fn transform_for_aggregator(
        self,
        aggregator: Address,
        aggregator_costs: AggregatorCosts,
        new_signature: Bytes,
    ) -> Self;

    /// Returns the original signature of the user operation
    /// Post-aggregator transformation.
    ///
    /// Empty if the user operation has not been transformed for an aggregator.
    fn original_signature(&self) -> &Bytes;

    /// Sets the original signature back to the user operation
    fn with_original_signature(self) -> Self;

    /// Returns the length of any extra data that is included alongside the user operation in a transaction.
    ///
    /// This is used during DA calculation to charge for the cost of this extra data. It is assumed that all of this
    /// data is random and not compressible.
    ///
    /// An example of extra data is the portion of an aggregated signature that this UO contributes.
    fn extra_data_len(&self, bundle_size: usize) -> usize;

    /// Gas limit functions
    ///
    /// Gas limit: Total as limit for the bundle transaction
    ///     - This value is required to be high enough so that the bundle transaction does not
    ///         run out of gas.
    /// Execution gas limit: Gas spent during the execution part of the bundle transaction
    ///     - This value is typically limited by block builders/sequencers and is the value by which
    ///         we will limit the amount of gas used in a bundle.
    ///
    /// For example, on Arbitrum chains the L1-DA gas portion is added at the beginning of transaction execution
    /// and uses up the gas limit of the transaction. However, this L1-DA portion is not part of the maximum gas
    /// allowed by the sequencer per block.
    ///
    /// If calculating the gas limit value to put on a bundle transaction, use the gas limit functions.
    /// If limiting the size of a bundle transaction to adhere to block gas limit, use the execution gas limit functions.
    ///
    /// Returns the gas limit that applies to bundle's total gas limit
    ///
    /// On an L2 this is the total gas limit for the bundle transaction ~including~ any potential DA costs
    /// if the chain requires it.
    ///
    /// This is needed to set the gas limit for the bundle transaction.
    ///
    /// NOTE: This does not use UO supplied PVG's, but instead recalculates the bundle overhead based on
    /// the bundle size. EIP-7623 calldata increase is not included.
    ///
    /// `bundle_size` is the size of the bundle if applying shared gas to the gas limit, otherwise `None`.
    fn bundle_gas_limit(&self, chain_spec: &ChainSpec, bundle_size: Option<usize>) -> u128 {
        self.pre_verification_bundle_gas_limit(chain_spec, bundle_size)
            + self.bundle_gas_limit_without_pvg()
    }

    /// Returns the combined gas limit for a user operation.
    fn bundle_gas_limit_without_pvg(&self) -> u128 {
        self.total_verification_gas_limit()
            + self.required_pre_execution_buffer()
            + self.call_gas_limit()
            + self.paymaster_post_op_gas_limit()
    }

    /// Returns the gas limit that applies to the computation portion of a bundle's gas limit
    ///
    /// On an L2 this is the total gas limit for the bundle transaction ~excluding~ any potential DA costs.
    ///
    /// This is needed to limit the size of the bundle transaction to adhere to the block gas limit.
    ///
    /// NOTE: This does not use UO supplied PVG's, but instead recalculates the bundle overhead based on
    /// the bundle size. EIP-7623 calldata increase is not included.
    ///
    /// `bundle_size` is the size of the bundle if applying shared gas to the gas limit, otherwise `None`.
    fn bundle_computation_gas_limit(
        &self,
        chain_spec: &ChainSpec,
        bundle_size: Option<usize>,
    ) -> u128 {
        self.pre_verification_execution_gas_limit(chain_spec, bundle_size)
            + self.bundle_gas_limit_without_pvg()
    }

    /// Returns the gas limit that applies to the computation portion of a bundle's gas limit,
    /// using the simulation result for whether the paymaster requires a post-op.
    ///
    /// Defaults to `bundle_computation_gas_limit`. Entry point versions can override this to
    /// size the gas limit more tightly when the chain spec allows it.
    ///
    /// `bundle_size` is the size of the bundle if applying shared gas to the gas limit, otherwise `None`.
    fn bundle_computation_gas_limit_with_post_op(
        &self,
        chain_spec: &ChainSpec,
        bundle_size: Option<usize>,
        _requires_post_op: bool,
    ) -> u128 {
        self.bundle_computation_gas_limit(chain_spec, bundle_size)
    }

    /// Returns the portion of pre-verification gas the applies to the DA portion of a bundle's gas limit
    ///
    /// On an L2 this is the portion of the pre_verification_gas that is due to DA costs
    ///
    /// `bundle_size` is the size of the bundle if applying shared gas to the gas limit, otherwise `None`.
    fn pre_verification_da_gas_limit(
        &self,
        chain_spec: &ChainSpec,
        bundle_size: Option<usize>,
    ) -> u128 {
        // On some chains (OP bedrock) the DA gas fee is charged via pre_verification_gas
        // but this not part of the gas limit of the transaction.
        //
        // On other chains (Arbitrum), the DA portion IS charged in the gas limit, so calculate it here.
        if chain_spec.da_pre_verification_gas && chain_spec.include_da_gas_in_gas_limit {
            self.pre_verification_gas()
                .saturating_sub(self.pre_verification_execution_gas_limit(chain_spec, bundle_size))
        } else {
            0
        }
    }

    /// Returns the portion of pre-verification gas the applies to the execution portion of a bundle's gas limit
    ///
    /// On an L2 this is the total gas limit for the bundle transaction ~excluding~ any potential DA costs
    ///
    /// `bundle_size` is the size of the bundle if applying shared gas to the gas limit, otherwise `None`.
    fn pre_verification_execution_gas_limit(
        &self,
        chain_spec: &ChainSpec,
        bundle_size: Option<usize>,
    ) -> u128 {
        self.static_pre_verification_gas(chain_spec)
            .saturating_add(optional_bundle_per_uo_shared_gas(chain_spec, bundle_size))
            .saturating_add(self.authorization_gas_limit(chain_spec))
            .saturating_add(self.aggregator_gas_limit(chain_spec, bundle_size))
    }

    /// Returns the portion of pre-verification gas that applies to a bundle's total gas limit
    ///
    /// On an L2 this is the total gas limit for the bundle transaction ~including~ any potential DA costs
    ///
    /// `bundle_size` is the size of the bundle if applying shared gas to the gas limit, otherwise `None`.
    fn pre_verification_bundle_gas_limit(
        &self,
        chain_spec: &ChainSpec,
        bundle_size: Option<usize>,
    ) -> u128 {
        self.pre_verification_execution_gas_limit(chain_spec, bundle_size)
            + self.pre_verification_da_gas_limit(chain_spec, bundle_size)
    }

    /// Returns the effective verification gas limit efficiency reject threshold
    ///
    /// Accounts for the v0.6 complexities of verification gas limit calculation
    fn effective_verification_gas_limit_efficiency_reject_threshold(
        &self,
        verification_gas_limit_efficiency_reject_threshold: f64,
    ) -> f64;

    /// Returns the required pre-verification gas for the given user operation
    ///
    /// `bundle_size` is the size of the bundle
    /// `da_gas` is the DA gas cost for the user operation, calculated elsewhere
    /// `verification_efficiency_accept_threshold` is the threshold for the verification efficiency
    /// If set - the PVG will be increased to account for the calldata floor gas, else calldata floor gas is ignored
    /// `state` is the on-chain state the state-dependent terms are priced with (see
    /// [`Self::state_pre_verification_gas`] and [`Self::authorization_state_discount`])
    fn required_pre_verification_gas(
        &self,
        chain_spec: &ChainSpec,
        bundle_size: usize,
        da_gas: u128,
        verification_gas_limit_efficiency_reject_threshold: Option<f64>,
        state: &PvgState,
    ) -> u128 {
        // State-dependent gas is real gas the bundle uses, so it counts towards the calldata
        // floor too.
        let execution_pvg = self
            .pre_verification_execution_gas_limit(chain_spec, Some(bundle_size))
            .saturating_sub(self.authorization_state_discount(chain_spec, state))
            .saturating_add(self.state_pre_verification_gas(chain_spec, state));
        let base_pvg = if let Some(thresh) = verification_gas_limit_efficiency_reject_threshold {
            increase_required_pvg_with_calldata_floor_gas(
                self,
                execution_pvg,
                da_gas,
                self.calldata_floor_gas_limit(chain_spec),
                thresh,
                self.verification_efficiency_credit(chain_spec),
            )
        } else {
            execution_pvg + da_gas
        };

        if chain_spec.charge_gas_limit_via_pvg {
            let total_vgl = self.total_verification_gas_limit();
            let cgl = self.call_gas_limit();

            let gas_limits = total_vgl + self.required_pre_execution_buffer() + cgl;
            base_pvg.saturating_add(gas_limits)
        } else {
            base_pvg
        }
    }

    /// Returns the total verification gas limit
    fn total_verification_gas_limit(&self) -> u128;

    /// Returns the required pre-execution buffer
    ///
    /// This should capture all of the gas that is needed to execute the user operation,
    /// minus the call gas limit. The entry point will check for this buffer before
    /// executing the user operation.
    fn required_pre_execution_buffer(&self) -> u128;

    /// Returns the limit of gas that may be used used prior to the execution of the user operation
    fn pre_op_gas_limit(&self) -> u128 {
        self.pre_verification_gas() + self.total_verification_gas_limit()
    }

    /// Returns the limit of gas that may be used during the execution of a user operation, including
    /// the paymaster post operation
    fn execution_gas_limit(&self) -> u128 {
        self.call_gas_limit() + self.paymaster_post_op_gas_limit()
    }

    /// Returns the total gas limit for the user operation (pre-op + execution)
    fn total_gas_limit(&self) -> u128 {
        self.pre_op_gas_limit() + self.execution_gas_limit()
    }

    /// Returns the limit of gas that may be used during the paymaster post operation
    fn paymaster_post_op_gas_limit(&self) -> u128;

    /// Returns the gas limit for the signature aggregator, 0 if no aggregator is used
    ///
    /// `bundle_size` is the size of the bundle if applying shared gas to the gas limit, otherwise `None`.
    fn aggregator_gas_limit(&self, chain_spec: &ChainSpec, bundle_size: Option<usize>) -> u128;

    /// Returns the gas limit for the authorization
    ///
    /// This is the worst case, for an authority that does not exist yet. See
    /// [`Self::authorization_state_discount`] for the part the authority's state can waive.
    fn authorization_gas_limit(&self, chain_spec: &ChainSpec) -> u128 {
        if self.authorization_tuple().is_some() {
            chain_spec.eip7702_authorization_gas()
        } else {
            0
        }
    }

    /// Returns the part of [`Self::authorization_gas_limit`] that the authority's state shows
    /// will not be charged: the new account gas if the authority exists, and also the
    /// delegation gas if it already has code. 0 for an unknown state, and when the gas schedule
    /// has no state-dependent authorization gas.
    fn authorization_state_discount(&self, chain_spec: &ChainSpec, state: &PvgState) -> u128 {
        if self.authorization_tuple().is_none() {
            return 0;
        }
        match state.authority {
            None | Some(AuthorityState::Missing) => 0,
            Some(AuthorityState::NoCode) => chain_spec.eip7702_authorization_new_account_gas(),
            Some(AuthorityState::HasCode) => chain_spec
                .eip7702_authorization_new_account_gas()
                .saturating_add(chain_spec.eip7702_authorization_delegation_gas()),
        }
    }

    /// Returns the EIP-8037 state gas the authorization will be charged before the EntryPoint
    /// runs: creating the authority account and writing its delegation indicator, less what the
    /// authority's state shows will not be charged. An unknown authority is priced as missing.
    /// Under Glamsterdam this comes out of a reservoir, which state overrides in a simulation
    /// do not show.
    fn authorization_state_gas(&self, chain_spec: &ChainSpec, state: &PvgState) -> u128 {
        if self.authorization_tuple().is_none() {
            return 0;
        }
        chain_spec
            .eip7702_authorization_new_account_gas()
            .saturating_add(chain_spec.eip7702_authorization_delegation_gas())
            .saturating_sub(self.authorization_state_discount(chain_spec, state))
    }

    /// Whether the sender pays for itself (no paymaster) and its EntryPoint deposit storage slot
    /// is empty, so the EntryPoint creates that slot when it writes the sender's deposit.
    /// `Some(false)` with a paymaster, which pays and receives the refund instead; `None` when the
    /// deposit is unknown.
    fn self_paying_sender_deposit_slot_is_empty(&self, state: &PvgState) -> Option<bool> {
        if self.paymaster().is_some() {
            Some(false)
        } else {
            state.sender_deposit_is_zero
        }
    }

    /// State gas of creating the sender's EntryPoint deposit slot (EIP-8037), for a sender paying
    /// for itself whose slot is empty or unknown (see
    /// [`Self::self_paying_sender_deposit_slot_is_empty`]). 0 otherwise, and 0 when the gas
    /// schedule has no such term.
    ///
    /// Such a sender pays for that slot twice:
    /// - Inside validation, when it pays `missingAccountFunds`. The EntryPoint clears the slot
    ///   again when it takes the prefund, which refills the state gas before `preOpGas` is
    ///   measured, but the verification gas limit has to cover it. Gas estimation adds it to the
    ///   verification gas limit.
    /// - In the refund write after the EntryPoint stops metering, which re-creates the slot (see
    ///   [`Self::state_pre_verification_gas`]).
    fn zero_deposit_slot_state_gas(&self, chain_spec: &ChainSpec, state: &PvgState) -> u128 {
        if self
            .self_paying_sender_deposit_slot_is_empty(state)
            .unwrap_or(true)
        {
            chain_spec.zero_deposit_refund_gas()
        } else {
            0
        }
    }

    /// Verification gas the pool's efficiency check counts as used on top of what this
    /// operation meters: the state gas of creating the sender's deposit slot, for any sender
    /// paying for itself (see [`Self::zero_deposit_slot_state_gas`]). 0 with a paymaster, and 0
    /// when the gas schedule has no such term.
    ///
    /// Gas estimation adds that state gas to the verification gas limit when the sender's slot
    /// is empty, and admission cannot tell whether a limit was sized for an empty slot: the slot
    /// may have filled since the operation was estimated. So the credit goes to every self-paying
    /// operation, whatever its deposit state or fees, which lets it reserve up to
    /// `credit / threshold` more verification gas than it uses. Anything relying on the
    /// efficiency check's minimum, such as the calldata floor, has to assume the same credit.
    fn verification_efficiency_credit(&self, chain_spec: &ChainSpec) -> u128 {
        if self.paymaster().is_none() {
            chain_spec.zero_deposit_refund_gas()
        } else {
            0
        }
    }

    /// Returns extra pre-verification gas that depends on on-chain state: unmetered state gas
    /// the EntryPoint spends for this user operation (EIP-8037). 0 when the gas schedule has
    /// no such term.
    ///
    /// A sender paying for itself whose EntryPoint deposit slot is empty (or unknown) at bundle
    /// start: the refund write after metering re-creates the deposit slot (see
    /// [`Self::zero_deposit_slot_state_gas`]).
    ///
    /// At most [`max_state_pre_verification_gas`]: a new term here must be added there too.
    fn state_pre_verification_gas(&self, chain_spec: &ChainSpec, state: &PvgState) -> u128 {
        self.zero_deposit_slot_state_gas(chain_spec, state)
    }
}

/// Returns the most [`UserOperation::state_pre_verification_gas`] can be for any user operation
/// and state priced with `chain_spec`.
///
/// The builder lets a user operation bundled alone go over the bundle gas cap by its state gas,
/// and checks at startup that the cap has room for this much.
pub fn max_state_pre_verification_gas(chain_spec: &ChainSpec) -> u128 {
    chain_spec.zero_deposit_refund_gas()
}

/// Returns the unmetered gas of the EntryPoint copying `call_data` into memory for the inner
/// call, beyond what `per_user_op_word_gas` already prices (0 when the gas schedule has no such
/// term)
pub(crate) fn call_data_copy_gas(chain_spec: &ChainSpec, call_data: &Bytes) -> u128 {
    chain_spec.call_data_word_gas() * call_data.len().div_ceil(32) as u128
}

/// Returns the total shared gas for a bundle
pub fn bundle_shared_gas(chain_spec: &ChainSpec) -> u128 {
    chain_spec.transaction_intrinsic_gas()
}

/// Returns the shared gas per user operation for a given bundle size
///
/// `bundle_size` is the size of the bundle if applying shared gas to the gas limit, otherwise `None`.
pub fn bundle_per_uo_shared_gas(chain_spec: &ChainSpec, bundle_size: usize) -> u128 {
    if bundle_size == 0 {
        0
    } else {
        bundle_shared_gas(chain_spec).div_ceil(bundle_size as u128)
    }
}

/// Handle EIP-7623 calldata floor gas increase
///
/// The op's lowest payment counts the verification gas the pool's efficiency check guarantees it
/// uses: `threshold × verification gas limit`, less `verification_efficiency_credit`, the gas that
/// check credits on top of what the op meters (see
/// [`UserOperation::verification_efficiency_credit`]).
pub fn increase_required_pvg_with_calldata_floor_gas<UO: UserOperation>(
    op_with_limits: &UO,
    max_required_pvg_without_da: u128,
    da_gas: u128,
    required_calldata_floor_gas_limit: u128,
    verification_gas_limit_efficiency_reject_threshold: f64,
    verification_efficiency_credit: u128,
) -> u128 {
    let lowest_verification_gas = (op_with_limits.total_verification_gas_limit() as f64
        * op_with_limits.effective_verification_gas_limit_efficiency_reject_threshold(
            verification_gas_limit_efficiency_reject_threshold,
        )
        - verification_efficiency_credit as f64)
        .max(0.0);
    let lowest_gas_usage = (max_required_pvg_without_da as f64
        + op_with_limits.execution_gas_limit() as f64 * 0.1
        + lowest_verification_gas) as u128;
    let required_pvg_without_da = if lowest_gas_usage < required_calldata_floor_gas_limit {
        max_required_pvg_without_da + (required_calldata_floor_gas_limit - lowest_gas_usage)
    } else {
        max_required_pvg_without_da
    };

    required_pvg_without_da + da_gas
}

fn optional_bundle_per_uo_shared_gas(chain_spec: &ChainSpec, bundle_size: Option<usize>) -> u128 {
    if let Some(bundle_size) = bundle_size {
        bundle_per_uo_shared_gas(chain_spec, bundle_size)
    } else {
        0
    }
}

fn aggregator_gas_limit(
    chain_spec: &ChainSpec,
    agg_costs: &AggregatorCosts,
    bundle_size: Option<usize>,
) -> u128 {
    let shared_portion = if let Some(size) = bundle_size {
        (agg_costs.execution_fixed_gas
            + agg_costs.sig_fixed_length * chain_spec.calldata_non_zero_byte_gas())
        .div_ceil(size as u128)
    } else {
        0
    };

    let variable_portion = agg_costs.execution_variable_gas
        + agg_costs.sig_variable_length * chain_spec.calldata_non_zero_byte_gas();

    shared_portion + variable_portion
}

fn extra_data_len(agg_costs: &AggregatorCosts, bundle_size: usize) -> usize {
    let len =
        agg_costs.sig_fixed_length.div_ceil(bundle_size as u128) + agg_costs.sig_variable_length;
    len as usize
}

// PANICS: if the aggregator is not found in the chain spec
fn dummy_transform_for_aggregator<UO: UserOperation>(
    uo: UO,
    aggregator: Address,
    chain_spec: &ChainSpec,
) -> UO {
    let Some(agg) = chain_spec.get_signature_aggregator(&aggregator) else {
        panic!("Aggregator {aggregator:?} not found in chain spec");
    };
    uo.transform_for_aggregator(
        agg.address(),
        agg.costs().clone(),
        agg.dummy_uo_signature().clone(),
    )
}

/// User operation enum
#[derive(Debug, Clone, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum UserOperationVariant {
    /// User operation version 0.6
    V0_6(v0_6::UserOperation),
    /// User operation version 0.7
    V0_7(v0_7::UserOperation),
}

impl UserOperation for UserOperationVariant {
    type OptionalGas = UserOperationOptionalGas;

    fn entry_point_version(&self) -> EntryPointVersion {
        match self {
            UserOperationVariant::V0_6(_) => EntryPointVersion::V0_6,
            UserOperationVariant::V0_7(op) => op.entry_point_version(),
        }
    }

    fn entry_point(&self) -> Address {
        match self {
            UserOperationVariant::V0_6(op) => op.entry_point(),
            UserOperationVariant::V0_7(op) => op.entry_point(),
        }
    }

    fn chain_id(&self) -> u64 {
        match self {
            UserOperationVariant::V0_6(op) => op.chain_id(),
            UserOperationVariant::V0_7(op) => op.chain_id(),
        }
    }

    fn hash(&self) -> B256 {
        match self {
            UserOperationVariant::V0_6(op) => op.hash(),
            UserOperationVariant::V0_7(op) => op.hash(),
        }
    }

    fn id(&self) -> UserOperationId {
        match self {
            UserOperationVariant::V0_6(op) => op.id(),
            UserOperationVariant::V0_7(op) => op.id(),
        }
    }

    fn sender(&self) -> Address {
        match self {
            UserOperationVariant::V0_6(op) => op.sender(),
            UserOperationVariant::V0_7(op) => op.sender(),
        }
    }

    fn nonce(&self) -> U256 {
        match self {
            UserOperationVariant::V0_6(op) => op.nonce(),
            UserOperationVariant::V0_7(op) => op.nonce(),
        }
    }

    fn paymaster(&self) -> Option<Address> {
        match self {
            UserOperationVariant::V0_6(op) => op.paymaster(),
            UserOperationVariant::V0_7(op) => op.paymaster(),
        }
    }

    fn factory(&self) -> Option<Address> {
        match self {
            UserOperationVariant::V0_6(op) => op.factory(),
            UserOperationVariant::V0_7(op) => op.factory(),
        }
    }

    fn aggregator(&self) -> Option<Address> {
        match self {
            UserOperationVariant::V0_6(op) => op.aggregator(),
            UserOperationVariant::V0_7(op) => op.aggregator(),
        }
    }

    fn call_data(&self) -> &Bytes {
        match self {
            UserOperationVariant::V0_6(op) => op.call_data(),
            UserOperationVariant::V0_7(op) => op.call_data(),
        }
    }

    fn max_gas_cost(&self) -> U256 {
        match self {
            UserOperationVariant::V0_6(op) => op.max_gas_cost(),
            UserOperationVariant::V0_7(op) => op.max_gas_cost(),
        }
    }

    fn entities(&'_ self) -> Vec<Entity> {
        match self {
            UserOperationVariant::V0_6(op) => op.entities(),
            UserOperationVariant::V0_7(op) => op.entities(),
        }
    }

    fn heap_size(&self) -> usize {
        match self {
            UserOperationVariant::V0_6(op) => op.heap_size(),
            UserOperationVariant::V0_7(op) => op.heap_size(),
        }
    }

    fn call_gas_limit(&self) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.call_gas_limit(),
            UserOperationVariant::V0_7(op) => op.call_gas_limit(),
        }
    }

    fn verification_gas_limit(&self) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.verification_gas_limit(),
            UserOperationVariant::V0_7(op) => op.verification_gas_limit(),
        }
    }

    fn total_verification_gas_limit(&self) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.total_verification_gas_limit(),
            UserOperationVariant::V0_7(op) => op.total_verification_gas_limit(),
        }
    }

    fn paymaster_post_op_gas_limit(&self) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.paymaster_post_op_gas_limit(),
            UserOperationVariant::V0_7(op) => op.paymaster_post_op_gas_limit(),
        }
    }

    fn required_pre_execution_buffer(&self) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.required_pre_execution_buffer(),
            UserOperationVariant::V0_7(op) => op.required_pre_execution_buffer(),
        }
    }

    fn bundle_computation_gas_limit_with_post_op(
        &self,
        chain_spec: &ChainSpec,
        bundle_size: Option<usize>,
        requires_post_op: bool,
    ) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.bundle_computation_gas_limit_with_post_op(
                chain_spec,
                bundle_size,
                requires_post_op,
            ),
            UserOperationVariant::V0_7(op) => op.bundle_computation_gas_limit_with_post_op(
                chain_spec,
                bundle_size,
                requires_post_op,
            ),
        }
    }

    fn pre_verification_gas(&self) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.pre_verification_gas(),
            UserOperationVariant::V0_7(op) => op.pre_verification_gas(),
        }
    }

    fn static_pre_verification_gas(&self, chain_spec: &ChainSpec) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.static_pre_verification_gas(chain_spec),
            UserOperationVariant::V0_7(op) => op.static_pre_verification_gas(chain_spec),
        }
    }

    fn calldata_floor_gas_limit(&self, chain_spec: &ChainSpec) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.calldata_floor_gas_limit(chain_spec),
            UserOperationVariant::V0_7(op) => op.calldata_floor_gas_limit(chain_spec),
        }
    }

    fn max_fee_per_gas(&self) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.max_fee_per_gas(),
            UserOperationVariant::V0_7(op) => op.max_fee_per_gas(),
        }
    }

    fn max_priority_fee_per_gas(&self) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.max_priority_fee_per_gas(),
            UserOperationVariant::V0_7(op) => op.max_priority_fee_per_gas(),
        }
    }

    fn signature(&self) -> &Bytes {
        match self {
            UserOperationVariant::V0_6(op) => op.signature(),
            UserOperationVariant::V0_7(op) => op.signature(),
        }
    }

    fn aggregator_gas_limit(&self, chain_spec: &ChainSpec, bundle_size: Option<usize>) -> u128 {
        match self {
            UserOperationVariant::V0_6(op) => op.aggregator_gas_limit(chain_spec, bundle_size),
            UserOperationVariant::V0_7(op) => op.aggregator_gas_limit(chain_spec, bundle_size),
        }
    }

    fn transform_for_aggregator(
        self,
        aggregator: Address,
        aggregator_costs: AggregatorCosts,
        new_signature: Bytes,
    ) -> Self {
        match self {
            UserOperationVariant::V0_6(op) => UserOperationVariant::V0_6(
                op.transform_for_aggregator(aggregator, aggregator_costs, new_signature),
            ),
            UserOperationVariant::V0_7(op) => UserOperationVariant::V0_7(
                op.transform_for_aggregator(aggregator, aggregator_costs, new_signature),
            ),
        }
    }

    fn original_signature(&self) -> &Bytes {
        match self {
            UserOperationVariant::V0_6(op) => op.original_signature(),
            UserOperationVariant::V0_7(op) => op.original_signature(),
        }
    }

    fn with_original_signature(self) -> Self {
        match self {
            UserOperationVariant::V0_6(op) => {
                UserOperationVariant::V0_6(op.with_original_signature())
            }
            UserOperationVariant::V0_7(op) => {
                UserOperationVariant::V0_7(op.with_original_signature())
            }
        }
    }

    fn extra_data_len(&self, bundle_size: usize) -> usize {
        match self {
            UserOperationVariant::V0_6(op) => op.extra_data_len(bundle_size),
            UserOperationVariant::V0_7(op) => op.extra_data_len(bundle_size),
        }
    }

    fn abi_encoded_size(&self) -> usize {
        match self {
            UserOperationVariant::V0_6(op) => op.abi_encoded_size(),
            UserOperationVariant::V0_7(op) => op.abi_encoded_size(),
        }
    }

    fn authorization_tuple(&self) -> Option<&Eip7702Auth> {
        match self {
            UserOperationVariant::V0_6(op) => op.authorization_tuple(),
            UserOperationVariant::V0_7(op) => op.authorization_tuple(),
        }
    }

    fn effective_verification_gas_limit_efficiency_reject_threshold(
        &self,
        verification_gas_limit_efficiency_reject_threshold: f64,
    ) -> f64 {
        match self {
            UserOperationVariant::V0_6(op) => op
                .effective_verification_gas_limit_efficiency_reject_threshold(
                    verification_gas_limit_efficiency_reject_threshold,
                ),
            UserOperationVariant::V0_7(op) => op
                .effective_verification_gas_limit_efficiency_reject_threshold(
                    verification_gas_limit_efficiency_reject_threshold,
                ),
        }
    }
}

impl UserOperationVariant {
    fn into_v0_6(self) -> Option<v0_6::UserOperation> {
        match self {
            UserOperationVariant::V0_6(op) => Some(op),
            _ => None,
        }
    }

    fn into_v0_7(self) -> Option<v0_7::UserOperation> {
        match self {
            UserOperationVariant::V0_7(op) => Some(op),
            _ => None,
        }
    }

    /// Returns the user operation type
    pub fn uo_type(&self) -> EntryPointVersion {
        match self {
            UserOperationVariant::V0_6(_) => EntryPointVersion::V0_6,
            UserOperationVariant::V0_7(_) => EntryPointVersion::V0_7,
        }
    }

    /// True if the UO is v0.7 type
    pub fn is_v0_7(&self) -> bool {
        matches!(self, UserOperationVariant::V0_7(_))
    }

    /// True if the UO is v0.6 type
    pub fn is_v0_6(&self) -> bool {
        matches!(self, UserOperationVariant::V0_6(_))
    }
}

/// User operation optional gas enum
#[derive(Debug, Clone)]
pub enum UserOperationOptionalGas {
    /// User operation optional gas for version 0.6
    V0_6(v0_6::UserOperationOptionalGas),
    /// User operation optional gas for version 0.7
    V0_7(v0_7::UserOperationOptionalGas),
}

impl UserOperationOptionalGas {
    /// Returns the user operation type
    pub fn single_uo_bundle_size_bytes(&self) -> usize {
        let abi_size = match self {
            UserOperationOptionalGas::V0_6(op) => op.abi_encoded_size(),
            UserOperationOptionalGas::V0_7(op) => op.abi_encoded_size(),
        };
        abi_size + BUNDLE_BYTE_OVERHEAD + USER_OP_OFFSET_WORD_SIZE
    }

    /// Returns the EIP-7702 auth address
    pub fn eip7702_auth_address(&self) -> Option<Address> {
        match self {
            UserOperationOptionalGas::V0_6(op) => op.eip7702_auth_address,
            UserOperationOptionalGas::V0_7(op) => op.eip7702_auth_address,
        }
    }
}

/// Gas estimate
#[derive(Debug, Clone)]
pub struct GasEstimate {
    /// Pre verification gas
    pub pre_verification_gas: u128,
    /// Call gas limit
    pub call_gas_limit: u128,
    /// Verification gas limit
    pub verification_gas_limit: u128,
    /// Paymaster verification gas limit
    ///
    /// v0.6: unused
    ///
    /// v0.7: populated only if the user operation has a paymaster
    pub paymaster_verification_gas_limit: Option<u128>,
}

/// User operations per aggregator
#[derive(Debug, Eq, PartialEq, Clone, Default)]
pub struct UserOpsPerAggregator<UO: UserOperation> {
    /// User operations
    pub user_ops: Vec<UO>,
    /// Aggregator address, zero if no aggregator is used
    pub aggregator: Address,
    /// Aggregator signature, empty if no aggregator is used
    pub signature: Bytes,
}

impl<UO: UserOperation + Into<UserOperationVariant>> UserOpsPerAggregator<UO> {
    /// Convert the user operations to a vector of user operation variants
    pub fn into_uo_variants(self) -> UserOpsPerAggregator<UserOperationVariant> {
        UserOpsPerAggregator {
            user_ops: self.user_ops.into_iter().map(|uo| uo.into()).collect(),
            aggregator: self.aggregator,
            signature: self.signature,
        }
    }
}

/// Byte counts of a user operation's ABI encoding
///
/// Cached instead of gas costs so that costs always use the gas schedule of the block being
/// priced.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CalldataStats {
    total_bytes: usize,
    non_zero_bytes: usize,
}

impl CalldataStats {
    pub(crate) fn of<UO: SolValue>(uo: &UO) -> Self {
        let data = uo.abi_encode();
        Self {
            total_bytes: data.len(),
            non_zero_bytes: data.iter().filter(|&&x| x != 0).count(),
        }
    }

    pub(crate) fn gas_cost(&self, chain_spec: &ChainSpec) -> u128 {
        let length_in_words: u128 = (self.total_bytes as u128 + 31) >> 5; // ceil(encoded_op.len() / 32)
        let call_data_cost = chain_spec.calldata_zero_byte_gas() * self.zero_bytes()
            + chain_spec.calldata_non_zero_byte_gas() * self.non_zero_bytes as u128;
        call_data_cost + chain_spec.per_user_op_word_gas() * length_in_words
    }

    pub(crate) fn floor_gas_cost(&self, chain_spec: &ChainSpec) -> u128 {
        chain_spec.calldata_floor_zero_byte_gas() * self.zero_bytes()
            + chain_spec.calldata_floor_non_zero_byte_gas() * self.non_zero_bytes as u128
    }

    fn zero_bytes(&self) -> u128 {
        (self.total_bytes - self.non_zero_bytes) as u128
    }
}

/// Calculates the size a byte array padded to the next largest multiple of 32
pub(crate) fn byte_array_abi_len(b: &Bytes) -> usize {
    (b.len() + 31) & !31
}

/// Returns the default value if the option is None or the value is equal to the equal value
pub(crate) fn default_if_none_or_equal<V: Copy + PartialEq>(
    v: Option<V>,
    default: V,
    equal: V,
) -> V {
    v.filter(|v| v != &equal).unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_byte_array_abi_len() {
        let b = Bytes::from(vec![0u8; 32]);
        assert_eq!(byte_array_abi_len(&b), 32);

        let b = Bytes::from(vec![0u8; 31]);
        assert_eq!(byte_array_abi_len(&b), 32);

        let b = Bytes::from(vec![0u8; 33]);
        assert_eq!(byte_array_abi_len(&b), 64);
    }

    #[test]
    fn test_total_gas_limit_includes_paymaster_post_op() {
        use crate::{
            EntryPointVersion,
            chain::ChainSpec,
            v0_7::{UserOperationBuilder, UserOperationRequiredFields},
        };

        let uo = UserOperationBuilder::new(
            &ChainSpec::default(),
            EntryPointVersion::V0_7,
            UserOperationRequiredFields {
                sender: Address::from([1; 20]),
                nonce: U256::ZERO,
                call_data: Bytes::new(),
                call_gas_limit: 100,
                verification_gas_limit: 200,
                pre_verification_gas: 300,
                max_priority_fee_per_gas: 1,
                max_fee_per_gas: 1,
                signature: Bytes::new(),
            },
        )
        .paymaster(Address::from([2; 20]), 400, 500, Bytes::new())
        .build();

        // pre_op = pvg(300) + verification(200) + paymaster_verification(400)
        // execution = call(100) + paymaster_post_op(500)
        assert_eq!(uo.total_gas_limit(), 1500);
    }
}

/// Regression fixtures measured on glamsterdam-devnet-8 with EntryPoint v0.7 (see
/// `test/pvg-calibration`). Each fixture is the `handleOps` calldata of a mined bundle together
/// with its measured unmetered gas (`receipt.gasUsed - Σ actualGasUsed`), which is what the
/// bundle's pre-verification gas has to cover.
#[cfg(test)]
mod glamsterdam_tests {
    use alloy_primitives::hex;
    use alloy_sol_types::SolCall;
    use rundler_contracts::v0_7::IEntryPoint;

    use super::*;
    use crate::{
        EntryPointVersion,
        chain::ForkActivation,
        v0_7::{
            UserOperation as UserOperationV0_7, UserOperationBuilder, UserOperationRequiredFields,
        },
    };

    const DEVNET_CHAIN_ID: u64 = 7091047534;

    fn glamsterdam_spec() -> ChainSpec {
        ChainSpec {
            id: DEVNET_CHAIN_ID,
            glamsterdam_activation: ForkActivation::Genesis,
            ..ChainSpec::default()
        }
        .at_timestamp(0)
        .into_owned()
    }

    fn fixture_ops(
        calldata_hex: &str,
        spec: &ChainSpec,
        with_auth: bool,
    ) -> Vec<UserOperationV0_7> {
        let calldata = hex::decode(calldata_hex.trim()).unwrap();
        let call = IEntryPoint::handleOpsCall::abi_decode(&calldata).unwrap();
        call.ops
            .into_iter()
            .map(|packed| {
                let auth =
                    with_auth.then(|| Eip7702Auth::new_dummy(DEVNET_CHAIN_ID, Address::ZERO));
                UserOperationBuilder::from_packed(packed, spec, EntryPointVersion::V0_7, auth)
                    .unwrap()
                    .build()
            })
            .collect()
    }

    /// Σ required PVG for a bundle of `ops`, as gas estimation computes it (no floor top-up)
    fn predicted(ops: &[UserOperationV0_7], spec: &ChainSpec, state: &PvgState) -> u128 {
        ops.iter()
            .map(|op| op.required_pre_verification_gas(spec, ops.len(), 0, None, state))
            .sum()
    }

    /// The prediction must cover the measured gas, and must not overcharge by more than
    /// `max_overcharge`.
    fn assert_covers(predicted: u128, measured: u128, max_overcharge: u128) {
        let overcharge = predicted.checked_sub(measured).expect("undercharged");
        assert!(overcharge <= max_overcharge, "overcharged by {overcharge}");
    }

    const PREFUNDED: PvgState = PvgState {
        sender_deposit_is_zero: Some(false),
        authority: None,
    };

    #[test]
    fn paymaster_op_n1() {
        let spec = glamsterdam_spec();
        let ops = fixture_ops(
            include_str!("testdata/glamsterdam_devnet8/paymaster_n1.hex"),
            &spec,
            false,
        );
        // A paymaster pays, so the sender deposit does not matter.
        assert_covers(predicted(&ops, &spec, &PvgState::unknown()), 41_789, 300);
    }

    #[test]
    fn self_pay_prefunded_n2() {
        let spec = glamsterdam_spec();
        let ops = fixture_ops(
            include_str!("testdata/glamsterdam_devnet8/self_pay_prefunded_n2.hex"),
            &spec,
            false,
        );
        // Multi-op bundles stay conservatively overcharged: ~14k of real per-bundle overhead is
        // still booked per op, as before Glamsterdam.
        assert_covers(predicted(&ops, &spec, &PREFUNDED), 53_492, 15_000);
    }

    #[test]
    fn self_pay_zero_deposit_n2() {
        let spec = glamsterdam_spec();
        let ops = fixture_ops(
            include_str!("testdata/glamsterdam_devnet8/self_pay_zero_deposit_n2.hex"),
            &spec,
            false,
        );
        let zero_deposit = PvgState {
            sender_deposit_is_zero: Some(true),
            authority: None,
        };
        let p = predicted(&ops, &spec, &zero_deposit);
        assert_covers(p, 249_332, 15_000);
        // Unknown deposit is priced as zero.
        assert_eq!(predicted(&ops, &spec, &PvgState::unknown()), p);
        // Exactly the refund write per op on top of a prefunded sender.
        assert_eq!(p - predicted(&ops, &spec, &PREFUNDED), 2 * 97_920);
    }

    #[test]
    fn zero_deposit_slot_state_gas() {
        let spec = glamsterdam_spec();
        let self_paying = fixture_ops(
            include_str!("testdata/glamsterdam_devnet8/self_pay_zero_deposit_n2.hex"),
            &spec,
            false,
        );
        let sponsored = fixture_ops(
            include_str!("testdata/glamsterdam_devnet8/paymaster_n1.hex"),
            &spec,
            false,
        );
        for (deposit_is_zero, slot_state_gas) in
            [(Some(true), 97_920), (None, 97_920), (Some(false), 0)]
        {
            let state = PvgState {
                sender_deposit_is_zero: deposit_is_zero,
                authority: None,
            };
            assert_eq!(
                self_paying[0].self_paying_sender_deposit_slot_is_empty(&state),
                deposit_is_zero
            );
            assert_eq!(
                self_paying[0].zero_deposit_slot_state_gas(&spec, &state),
                slot_state_gas
            );
            // The same slot, re-created by the refund write after metering
            assert_eq!(
                self_paying[0].state_pre_verification_gas(&spec, &state),
                slot_state_gas
            );
            // A paymaster pays and receives the refund, whatever the sender's deposit
            assert_eq!(
                sponsored[0].self_paying_sender_deposit_slot_is_empty(&state),
                Some(false)
            );
            assert_eq!(sponsored[0].zero_deposit_slot_state_gas(&spec, &state), 0);
        }
        // No such term before Glamsterdam
        assert_eq!(
            self_paying[0].zero_deposit_slot_state_gas(&ChainSpec::default(), &PvgState::unknown()),
            0
        );
    }

    /// `max_state_pre_verification_gas` bounds `state_pre_verification_gas` for every op shape
    /// and state, and is reached: before and after Glamsterdam, and with the schedules merged
    /// while an activation is pending. The builder sizes its single-op state gas headroom with it.
    #[test]
    fn max_state_pre_verification_gas_bounds_every_op() {
        let mut states = Vec::new();
        for sender_deposit_is_zero in [None, Some(true), Some(false)] {
            for authority in [
                None,
                Some(AuthorityState::Missing),
                Some(AuthorityState::NoCode),
                Some(AuthorityState::HasCode),
            ] {
                states.push(PvgState {
                    sender_deposit_is_zero,
                    authority,
                });
            }
        }
        let pending_activation = ChainSpec {
            id: DEVNET_CHAIN_ID,
            glamsterdam_activation: ForkActivation::Timestamp(1),
            ..ChainSpec::default()
        }
        .for_bundle_inclusion_after(0)
        .into_owned();

        for (spec, priced) in [
            (ChainSpec::default(), false),
            (glamsterdam_spec(), true),
            (pending_activation, true),
        ] {
            let max = max_state_pre_verification_gas(&spec);
            assert_eq!(max > 0, priced, "{max}");
            let self_paying =
                include_str!("testdata/glamsterdam_devnet8/self_pay_zero_deposit_n2.hex");
            let ops = [
                fixture_ops(self_paying, &spec, false),
                // With a 7702 authorization, whose state gas is in the authorization gas instead
                fixture_ops(self_paying, &spec, true),
                fixture_ops(
                    include_str!("testdata/glamsterdam_devnet8/paymaster_n1.hex"),
                    &spec,
                    false,
                ),
                fixture_ops(
                    include_str!("testdata/glamsterdam_devnet8/auth_empty_paymaster_n1.hex"),
                    &spec,
                    true,
                ),
            ]
            .concat();
            let mut most = 0;
            for op in &ops {
                for state in &states {
                    let state_gas = op.state_pre_verification_gas(&spec, state);
                    assert!(state_gas <= max, "{state_gas} > {max} with {state:?}");
                    most = most.max(state_gas);
                }
            }
            assert_eq!(most, max, "the bound is reached");
        }
    }

    /// A self-paying op with `call_data_len` non-zero bytes of call data and no execution gas,
    /// and the same op with a paymaster
    fn floor_ops(
        spec: &ChainSpec,
        verification_gas_limit: u128,
        call_data_len: usize,
    ) -> (UserOperationV0_7, UserOperationV0_7) {
        let required = || UserOperationRequiredFields {
            sender: Address::repeat_byte(0x11),
            nonce: U256::ZERO,
            call_data: vec![1; call_data_len].into(),
            call_gas_limit: 0,
            verification_gas_limit,
            pre_verification_gas: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 1,
            signature: Bytes::new(),
        };
        let self_paying =
            UserOperationBuilder::new(spec, EntryPointVersion::V0_7, required()).build();
        let sponsored = UserOperationBuilder::new(spec, EntryPointVersion::V0_7, required())
            .paymaster(Address::repeat_byte(0x22), 50_000, 0, Bytes::new())
            .build();
        (self_paying, sponsored)
    }

    #[test]
    fn verification_efficiency_credit() {
        let spec = glamsterdam_spec();
        let (self_paying, sponsored) = floor_ops(&spec, 200_000, 0);
        assert_eq!(self_paying.verification_efficiency_credit(&spec), 97_920);
        assert_eq!(sponsored.verification_efficiency_credit(&spec), 0);
        assert_eq!(
            self_paying.verification_efficiency_credit(&ChainSpec::default()),
            0
        );
    }

    #[test]
    fn calldata_floor_assumes_the_efficiency_credit() {
        let spec = glamsterdam_spec();
        // 0.5 keeps threshold × limit exact in f64
        let threshold = 0.5;
        // A set deposit slot leaves out the refund-write term, to isolate the credit
        let base = |op: &UserOperationV0_7| {
            op.required_pre_verification_gas(&spec, 1, 0, None, &PREFUNDED)
        };
        // The required PVG with the floor, with and without the op's credit
        let with_and_without = |op: &UserOperationV0_7| {
            let floor = op.calldata_floor_gas_limit(&spec);
            let credit = op.verification_efficiency_credit(&spec);
            (
                increase_required_pvg_with_calldata_floor_gas(
                    op,
                    base(op),
                    0,
                    floor,
                    threshold,
                    credit,
                ),
                increase_required_pvg_with_calldata_floor_gas(op, base(op), 0, floor, threshold, 0),
            )
        };

        // The floor binds and 0.5 × 400K is above the credit: exactly the credit more
        let (self_paying, sponsored) = floor_ops(&spec, 400_000, 10_000);
        let (with, without) = with_and_without(&self_paying);
        assert!(without > base(&self_paying), "the floor must bind");
        assert_eq!(with - without, 97_920);
        // A paymaster op gets no credit
        let (with, without) = with_and_without(&sponsored);
        assert_eq!(with, without);

        // 0.5 × 100K is below the credit: the verification gas counted stops at 0
        let (self_paying, _) = floor_ops(&spec, 100_000, 10_000);
        let (with, without) = with_and_without(&self_paying);
        assert_eq!(with - without, 50_000);

        // The floor does not bind: no change
        let (self_paying, _) = floor_ops(&spec, 400_000, 0);
        assert_eq!(
            with_and_without(&self_paying),
            (base(&self_paying), base(&self_paying))
        );
    }

    #[test]
    fn estimation_and_precheck_require_the_same_floor_pvg() {
        let spec = glamsterdam_spec();
        let (self_paying, sponsored) = floor_ops(&spec, 400_000, 10_000);
        for op in [&self_paying, &sponsored] {
            for state in [PREFUNDED, PvgState::unknown()] {
                // As gas estimation computes it: the PVG without the floor, then the floor
                let estimated = increase_required_pvg_with_calldata_floor_gas(
                    op,
                    op.required_pre_verification_gas(&spec, 1, 0, None, &state),
                    0,
                    op.calldata_floor_gas_limit(&spec),
                    0.4,
                    op.verification_efficiency_credit(&spec),
                );
                // As precheck, the pool and the builder compute it
                assert_eq!(
                    estimated,
                    op.required_pre_verification_gas(&spec, 1, 0, Some(0.4), &state)
                );
            }
        }
    }

    #[test]
    fn authorization_missing_authority_n1() {
        let spec = glamsterdam_spec();
        let ops = fixture_ops(
            include_str!("testdata/glamsterdam_devnet8/auth_empty_paymaster_n1.hex"),
            &spec,
            true,
        );
        let state = PvgState {
            sender_deposit_is_zero: None,
            authority: Some(AuthorityState::Missing),
        };
        assert_covers(predicted(&ops, &spec, &state), 277_395, 300);
        // Unknown authority is priced as missing.
        assert_eq!(
            predicted(&ops, &spec, &PvgState::unknown()),
            predicted(&ops, &spec, &state)
        );
    }

    #[test]
    fn authorization_existing_authority_n1() {
        let spec = glamsterdam_spec();
        let ops = fixture_ops(
            include_str!("testdata/glamsterdam_devnet8/auth_funded_paymaster_n1.hex"),
            &spec,
            true,
        );
        let state = PvgState {
            sender_deposit_is_zero: None,
            authority: Some(AuthorityState::NoCode),
        };
        assert_covers(predicted(&ops, &spec, &state), 93_795, 300);

        // Re-delegation (measured +16,816 over the no-auth baseline of 41,789).
        let delegated = PvgState {
            sender_deposit_is_zero: None,
            authority: Some(AuthorityState::HasCode),
        };
        assert_covers(predicted(&ops, &spec, &delegated), 41_789 + 16_816, 300);

        // The gas limit itself stays the worst case, whatever the state.
        assert_eq!(ops[0].authorization_gas_limit(&spec), 235_606);
    }

    #[test]
    fn large_call_data_n1() {
        let spec = glamsterdam_spec();
        // 1 KiB of callData: the EntryPoint's unmetered copy of callData was 30 gas short of
        // per_user_op_word_gas alone; the callData word gas covers it.
        for (fixture, measured) in [
            (
                include_str!("testdata/glamsterdam_devnet8/call_data_zero_1024_n1.hex"),
                44_670,
            ),
            (
                include_str!("testdata/glamsterdam_devnet8/call_data_non_zero_1024_n1.hex"),
                56_958,
            ),
        ] {
            let ops = fixture_ops(fixture, &spec, false);
            assert_covers(predicted(&ops, &spec, &PREFUNDED), measured, 300);
            assert_eq!(super::call_data_copy_gas(&spec, ops[0].call_data()), 6 * 32);
        }
    }

    #[test]
    fn pre_glamsterdam_prices_as_before() {
        let spec = ChainSpec {
            id: DEVNET_CHAIN_ID,
            eip7623_enabled: true,
            ..ChainSpec::default()
        };
        let ops = fixture_ops(
            include_str!("testdata/glamsterdam_devnet8/auth_empty_paymaster_n1.hex"),
            &spec,
            true,
        );
        let op = &ops[0];
        // No state-dependent gas, whatever the state.
        for state in [
            PvgState::unknown(),
            PvgState {
                sender_deposit_is_zero: Some(true),
                authority: Some(AuthorityState::HasCode),
            },
        ] {
            assert_eq!(op.state_pre_verification_gas(&spec, &state), 0);
            assert_eq!(op.authorization_state_discount(&spec, &state), 0);
            assert_eq!(
                op.required_pre_verification_gas(&spec, 1, 0, None, &state),
                op.pre_verification_execution_gas_limit(&spec, Some(1))
            );
        }
        assert_eq!(op.authorization_gas_limit(&spec), 25_000);
        assert_eq!(super::call_data_copy_gas(&spec, op.call_data()), 0);
    }
}

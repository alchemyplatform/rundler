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

use alloy_primitives::{Address, B256, U256};
use rundler_utils::math;

use crate::{
    Entity, EntityType, PvgState, StakeInfo, UserOperation, UserOperationPermissions,
    UserOperationVariant, ValidTimeRange, chain::ChainSpec, da::DAGasData, entity::EntityInfos,
};

/// Information about a pending bundle containing a user operation
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PendingBundleInfo {
    /// The transaction hash of the pending bundle
    pub tx_hash: B256,
    /// The block number at which the bundle was sent
    pub sent_at_block: u64,
    /// The address of the builder that sent the bundle
    pub builder_address: Address,
}

/// Extended status for a user operation in the pool
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PoolOperationStatus {
    /// The user operation
    pub uo: UserOperationVariant,
    /// The entry point address for this operation
    pub entry_point: Address,
    /// The block number at which the operation was added to the pool
    pub added_at_block: u64,
    /// The valid time range for this operation
    pub valid_time_range: ValidTimeRange,
    /// Information about the pending bundle, if any
    pub pending_bundle: Option<PendingBundleInfo>,
    /// Information about the preconfirmation, if any
    pub preconf_info: Option<PreconfInfo>,
}

/// The new head of the chain, as viewed by the pool
#[derive(Clone, Debug, Default)]
pub struct NewHead {
    /// The hash of the new head
    pub block_hash: B256,
    /// The number of the new head
    pub block_number: u64,
    /// The timestamp of the new head, `None` if sent by a pool that predates this field
    pub block_timestamp: Option<u64>,
    /// The updates to the state of the addresses
    pub address_updates: Vec<AddressUpdate>,
}

/// An the state of an address
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AddressUpdate {
    /// The address being tracked
    pub address: Address,
    /// The balance for the address
    pub balance: U256,
    /// Maybe a new nonce for the address
    pub nonce: Option<u64>,
    /// Mined transaction hashes
    pub mined_tx_hashes: Vec<B256>,
}

/// The reputation of an entity
#[derive(Debug, Clone)]
pub struct Reputation {
    /// The entity's address
    pub address: Address,
    /// Number of ops seen in the current interval
    pub ops_seen: u64,
    /// Number of ops included in the current interval
    pub ops_included: u64,
}

/// Reputation status for an entity
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u64)]
pub enum ReputationStatus {
    /// Entity is not throttled or banned
    Ok = 0,
    /// Entity is throttled
    Throttled = 1,
    /// Entity is banned
    Banned = 2,
}

/// Stake status structure
#[derive(Debug, Clone, Copy)]
pub struct StakeStatus {
    /// Address is staked
    pub is_staked: bool,
    /// Stake information about address
    pub stake_info: StakeInfo,
}

/// The metadata for a paymaster
#[derive(Debug, Default, Clone, Eq, PartialEq, Copy)]
pub struct PaymasterMetadata {
    /// Paymaster address
    pub address: Address,
    /// The on-chain balance of the paymaster
    pub confirmed_balance: U256,
    /// The pending balance is the confirm balance subtracted by
    /// the max cost of all the pending user operations that use the paymaster  
    pub pending_balance: U256,
}

/// A user operation with additional metadata from validation.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PoolOperation {
    /// The user operation stored in the pool
    pub uo: UserOperationVariant,
    /// The entry point address for this operation
    pub entry_point: Address,
    /// The aggregator address for this operation, if any.
    pub aggregator: Option<Address>,
    /// The valid time range for this operation.
    pub valid_time_range: ValidTimeRange,
    /// The expected code hash for all contracts accessed during validation for this operation.
    pub expected_code_hash: B256,
    /// The block hash simulation was completed at
    pub sim_block_hash: B256,
    /// The block number simulation was completed at
    pub sim_block_number: u64,
    /// Whether the account is staked.
    pub account_is_staked: bool,
    /// Staking information about all the entities.
    pub entity_infos: EntityInfos,
    /// The DA gas data for this operation
    pub da_gas_data: DAGasData,
    /// The matched filter ID for this operation
    pub filter_id: Option<String>,
    /// Permissions for this operation
    pub perms: UserOperationPermissions,
    /// Whether the sender is a 7702 delegation
    pub sender_is_7702: bool,
    /// The state-gas reservoir `R` this op is bundled with if it is in reservoir mode: its
    /// preVerificationGas surplus over the metered requirement, decided once at admission. A
    /// reservoir-mode op is bundled alone with `tx.gas = TX_MAX_GAS_LIMIT + R`, so its state gas
    /// comes from the reservoir. The EntryPoint does not see that gas, so the op pays for it
    /// through preVerificationGas, and its gas limits cover execution only.
    ///
    /// `None` for a metered op, whose bundle stays within
    /// [`TX_MAX_GAS_LIMIT`](crate::TX_MAX_GAS_LIMIT): its state gas is charged within its
    /// verification and call gas limits, and the EntryPoint meters it like execution gas.
    pub reservoir_gas: Option<u128>,
}

/// The preconfirmed information for an user operation
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PreconfInfo {
    /// The hash of the preconfirmed transaction
    pub tx_hash: B256,
}

impl PoolOperation {
    /// The gas a bundler sponsorship's `max_cost` must cover: the op's limits, plus its
    /// reservoir if it is sponsored. A sponsored op's PVG is zero, so its reservoir is not in
    /// its limits; a paying op's PVG already pays for its reservoir.
    pub fn total_gas_limit_with_reservoir(&self) -> u128 {
        let reservoir_gas = if self.perms.bundler_sponsorship.is_some() {
            self.reservoir_gas.unwrap_or(0)
        } else {
            0
        };
        self.uo.total_gas_limit() + reservoir_gas
    }

    /// The preVerificationGas this op needs to be bundled: its user operation's
    /// [`UserOperation::required_pre_verification_gas`], discounted by its
    /// `underpriced_bundle_pct` permission, plus its reservoir if it is in reservoir mode. The
    /// discount never applies to the reservoir.
    pub fn required_pre_verification_gas(
        &self,
        chain_spec: &ChainSpec,
        bundle_size: usize,
        da_gas: u128,
        verification_gas_limit_efficiency_reject_threshold: Option<f64>,
        pvg_state: &PvgState,
    ) -> u128 {
        let required_pvg = self.uo.required_pre_verification_gas(
            chain_spec,
            bundle_size,
            da_gas,
            verification_gas_limit_efficiency_reject_threshold,
            pvg_state,
        );
        let required_pvg = self
            .perms
            .underpriced_bundle_pct
            .map_or(required_pvg, |pct| math::percent_ceil(required_pvg, pct));
        required_pvg + self.reservoir_gas.unwrap_or(0)
    }

    /// Returns true if the operation contains the given entity.
    pub fn contains_entity(&self, entity: &Entity) -> bool {
        if let Some(ei) = self.entity_infos.get(entity.kind) {
            ei.entity.address == entity.address
        } else {
            false
        }
    }

    /// Returns an iterator over all entities that are included in this operation.
    pub fn entities(&'_ self) -> impl Iterator<Item = Entity> + '_ {
        self.entity_infos
            .entities()
            .map(|(t, ei)| Entity::new(t, ei.entity.address))
    }

    /// Return all the unstaked entities that are used in this operation.
    pub fn unstaked_entities(&'_ self) -> impl Iterator<Item = Entity> + '_ {
        self.entity_infos.entities().filter_map(|(t, ei)| {
            if ei.is_staked || ei.kind() == EntityType::Aggregator {
                None
            } else {
                Entity::new(t, ei.entity.address).into()
            }
        })
    }

    /// Compute the amount of heap memory the PoolOperation takes up.
    pub fn mem_size(&self) -> usize {
        std::mem::size_of::<Self>() + self.uo.heap_size()
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Bytes;

    use super::*;
    use crate::{
        EntryPointVersion,
        v0_7::{UserOperationBuilder, UserOperationRequiredFields},
    };

    fn pool_op(perms: UserOperationPermissions, reservoir_gas: Option<u128>) -> PoolOperation {
        let uo = UserOperationBuilder::new(
            &ChainSpec::default(),
            EntryPointVersion::V0_7,
            UserOperationRequiredFields {
                sender: Address::ZERO,
                nonce: U256::ZERO,
                call_data: Bytes::new(),
                signature: Bytes::new(),
                call_gas_limit: 100_000,
                verification_gas_limit: 100_000,
                pre_verification_gas: 0,
                max_fee_per_gas: 0,
                max_priority_fee_per_gas: 0,
            },
        )
        .build();
        PoolOperation {
            uo: UserOperationVariant::V0_7(uo),
            entry_point: Address::ZERO,
            aggregator: None,
            valid_time_range: ValidTimeRange::all_time(),
            expected_code_hash: B256::ZERO,
            sim_block_hash: B256::ZERO,
            sim_block_number: 0,
            account_is_staked: false,
            entity_infos: EntityInfos::default(),
            da_gas_data: DAGasData::Empty,
            filter_id: None,
            perms,
            sender_is_7702: false,
            reservoir_gas,
        }
    }

    #[test]
    fn required_pre_verification_gas_discounts_only_the_metered_requirement() {
        let chain_spec = ChainSpec::default();
        let required = |op: &PoolOperation| {
            op.required_pre_verification_gas(&chain_spec, 1, 1_000, None, &PvgState::unknown())
        };
        let metered = pool_op(UserOperationPermissions::default(), None);
        let base = metered.uo.required_pre_verification_gas(
            &chain_spec,
            1,
            1_000,
            None,
            &PvgState::unknown(),
        );
        assert_eq!(required(&metered), base);

        let discounted = UserOperationPermissions {
            underpriced_bundle_pct: Some(50),
            ..Default::default()
        };
        let discounted_base = math::percent_ceil(base, 50);
        assert!(discounted_base < base);
        assert_eq!(
            required(&pool_op(discounted.clone(), None)),
            discounted_base
        );
        // The discount never applies to the reservoir.
        assert_eq!(
            required(&pool_op(discounted, Some(1_000_000))),
            discounted_base + 1_000_000
        );
    }
}

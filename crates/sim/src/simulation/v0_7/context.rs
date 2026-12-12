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

use std::collections::{BTreeSet, HashMap, HashSet};

use alloy_primitives::{
    Address, Bytes, U256, address,
    hex::{self, FromHex},
    keccak256,
};
use alloy_sol_types::SolType;
use anyhow::{Context, bail};
use rundler_contracts::v0_7::ValidationResult;
use rundler_provider::{BlockId, EntryPoint, EvmProvider, SimulationProvider};
use rundler_types::{
    EntityInfos, EntityType, Opcode, UserOperation as UserOperationTrait, ValidationOutput,
    ValidationRevert, pool::SimulationViolation, v0_7::UserOperation,
};

use super::tracer::{
    CallInfo, ExitType, MethodInfo, SimulateValidationTracer, SimulateValidationTracerImpl,
    TopLevelCallInfo, TracerOutput,
};
use crate::{
    SimulationSettings, ViolationError,
    simulation::context::{
        self as sim_context, AccessInfo, AssociatedSlotsByAddress, Phase,
        TracerOutput as ContextTracerOutput, ValidationContext,
        ValidationContextProvider as ValidationContextProviderTrait,
    },
};

// Banned opcodes
//
// Some banned opcodes (i.e. CREATE/CREATE2) have special handling and aren't on this list.
const BANNED_OPCODES: &[Opcode] = &[
    Opcode::GAS,
    Opcode::GASPRICE,
    Opcode::GASLIMIT,
    Opcode::DIFFICULTY,
    Opcode::TIMESTAMP,
    Opcode::BASEFEE,
    Opcode::BLOCKHASH,
    Opcode::BLOBBASEFEE,
    Opcode::BLOBHASH,
    Opcode::NUMBER,
    Opcode::SLOTNUM,
    Opcode::SELFBALANCE,
    Opcode::BALANCE,
    Opcode::ORIGIN,
    Opcode::COINBASE,
    Opcode::SELFDESTRUCT,
];

// Pre calculated method signatures
const SIMULATE_VALIDATION_METHOD: &str = "0xee219423";
const CREATE_SENDER_METHOD: &str = "0x570e1a36";
const VALIDATE_USER_OP_METHOD: &str = "0x19822f7c";
const VALIDATE_PAYMASTER_USER_OP_METHOD: &str = "0x52b7512c";
const DEPOSIT_TO_METHOD: &str = "0xb760faf9";
// Max precompile address 0x10000
const MAX_PRECOMPILE_ADDRESS: Address = address!("0000000000000000000000000000000000010000");
// Max size of the top-level exit data recorded by the tracer. Must match the tracer's
// MAX_TOP_LEVEL_EXIT_DATA_BYTES.
const MAX_TOP_LEVEL_EXIT_DATA_BYTES: usize = 65_536;
// Max hex chars of undecodable exit data to include in an error
const MAX_LOGGED_EXIT_DATA_CHARS: usize = 4_000;

/// A provider for creating `ValidationContext` for entry point v0.7.
pub(crate) struct ValidationContextProvider<T> {
    simulate_validation_tracer: T,
    sim_settings: SimulationSettings,
    entry_point_address: Address,
}

#[async_trait::async_trait]
impl<T> ValidationContextProviderTrait for ValidationContextProvider<T>
where
    T: SimulateValidationTracer,
{
    type UO = UserOperation;

    async fn get_context(
        &self,
        op: Self::UO,
        block_id: BlockId,
    ) -> Result<ValidationContext<Self::UO>, ViolationError<SimulationViolation>> {
        let tracer_out = self
            .simulate_validation_tracer
            .trace_simulate_validation(op.clone(), block_id)
            .await?;

        let call_stack = self.parse_call_stack(tracer_out.calls.clone())?;

        let top = call_stack.last().context("No calls in call stack")?;
        if top.to != self.entry_point_address {
            Err(anyhow::anyhow!(
                "Top call in call stack is not to entry point"
            ))?
        }
        if top.method != SIMULATE_VALIDATION_METHOD {
            Err(anyhow::anyhow!(
                "Top call in call stack is not to simulateValidation"
            ))?
        }

        let mut entry_point_out = match Self::parse_top_call(top)? {
            Ok(validation_output) => validation_output,
            Err(revert) => Err(ViolationError::Violations(vec![
                SimulationViolation::ValidationRevert(revert),
            ]))?,
        };
        if entry_point_out.return_info.valid_until == 0.into() {
            entry_point_out.return_info.valid_until = u64::MAX.into();
        }

        let entity_infos = sim_context::infos_from_validation_output(
            op.factory(),
            op.sender(),
            op.paymaster(),
            &entry_point_out,
            &self.sim_settings,
        );

        let mut tracer_out = self.parse_tracer_out(&op, tracer_out)?;

        // Check the call stack for invalid calls
        for (i, call) in call_stack.iter().enumerate() {
            // Check calls to entry point
            if call.to == self.entry_point_address
                && (call.from != self.entry_point_address && call.from != Address::ZERO)
            {
                let phase = Self::get_nearest_entity_phase(&call_stack[i..], &entity_infos);

                // [OP-053] - can only call fallback from sender
                if call.method == "0x" && phase == 1 {
                    continue;
                }
                // [OP-052] - can only call depositTo() from sender or factory
                if call.method == DEPOSIT_TO_METHOD && phase < 2 {
                    continue;
                }

                // [OP-054] all other calls to entry point are banned
                tracer_out.phases[phase].called_banned_entry_point_method = true;
            }

            // [OP-061] calls with value are banned, except for the calls above
            if call.value.is_some_and(|v| v != U256::ZERO) {
                let phase = Self::get_nearest_entity_phase(&call_stack[i..], &entity_infos);
                tracer_out.phases[phase].called_non_entry_point_with_value = true;
            }

            // CREATE/CREATE2 handling
            let add_forbidden_opcode = |phase: &mut Phase, to: Address, opcode: Opcode| {
                phase
                    .forbidden_opcodes_used
                    .push(format!("{}:{}", to, opcode));
            };
            if call.call_type == Opcode::CREATE {
                // handling for CREATE [OP-032, EREP-060, EREP-061]
                let phase = Self::get_nearest_entity_phase(&call_stack[i..], &entity_infos);
                let tracer_phase = &mut tracer_out.phases[phase];

                match entity_type_from_phase(phase).context("Invalid phase from call stack")? {
                    EntityType::Factory => {
                        // EREP-061 - factory can use CREATE if staked
                        // call can be from any address
                        if entity_infos.factory.is_none_or(|f| !f.is_staked()) {
                            add_forbidden_opcode(tracer_phase, call.to, Opcode::CREATE);
                        }
                    }
                    EntityType::Account => {
                        // [OP-032] - account can use CREATE if a factory is present
                        // call must be from the account
                        if op.factory().is_none() || call.from != op.sender() {
                            add_forbidden_opcode(tracer_phase, call.to, Opcode::CREATE);
                        }
                    }
                    _ => {
                        add_forbidden_opcode(tracer_phase, call.to, Opcode::CREATE);
                    }
                }
            } else if call.call_type == Opcode::CREATE2 {
                // handling for CREATE2 [OP-031, EREP-060]
                let phase = Self::get_nearest_entity_phase(&call_stack[i..], &entity_infos);
                let tracer_phase = &mut tracer_out.phases[phase];

                match entity_type_from_phase(phase).context("Invalid phase from call stack")? {
                    EntityType::Factory => {
                        // call must be from the factory
                        if entity_infos
                            .factory
                            .is_none_or(|f| call.from != f.address())
                        {
                            add_forbidden_opcode(tracer_phase, call.to, Opcode::CREATE2);
                        }
                    }
                    EntityType::Account => {
                        // if factory is staked account can use CREATE2
                        // call must be from the account
                        if entity_infos.factory.is_none_or(|f| !f.is_staked())
                            || call.from != op.sender()
                        {
                            add_forbidden_opcode(tracer_phase, call.to, Opcode::CREATE2);
                        }
                    }
                    _ => {
                        add_forbidden_opcode(tracer_phase, call.to, Opcode::CREATE2);
                    }
                }
            }
        }

        Ok(ValidationContext {
            has_factory: op.factory().is_some(),
            op,
            block_id,
            entity_infos,
            entry_point_out,
            accessed_addresses: HashSet::new(),
            associated_addresses: tracer_out.associated_slots_by_address.addresses(),
            tracer_out,
        })
    }

    /// Get the violations specific to the particular entry point this provider targets.
    fn get_specific_violations(
        &self,
        context: &ValidationContext<Self::UO>,
    ) -> anyhow::Result<Vec<SimulationViolation>> {
        let mut violations = vec![];

        let &ValidationContext {
            entry_point_out, ..
        } = &context;

        if entry_point_out.return_info.account_sig_failed {
            violations.push(SimulationViolation::InvalidAccountSignature);
        }
        if entry_point_out.return_info.paymaster_sig_failed {
            violations.push(SimulationViolation::InvalidPaymasterSignature);
        }

        Ok(violations)
    }
}

#[derive(Debug)]
#[allow(unused)]
struct CallWithResult {
    call_type: Opcode,
    method: String,
    to: Address,
    from: Address,
    value: Option<U256>,
    gas: u64,
    gas_used: u64,
    exit_type: ExitType,
    exit_data: String,
    exit_data_truncated: bool,
}

impl<T> ValidationContextProvider<T> {
    fn parse_call_stack(&self, mut calls: Vec<CallInfo>) -> anyhow::Result<Vec<CallWithResult>> {
        let mut call_stack = Vec::new();
        let mut ret: Vec<CallWithResult> = Vec::new();
        let last_exit_info = calls.pop().context("call stack had no calls")?;
        for call in calls {
            match call {
                CallInfo::Exit(exit_info) => {
                    let method_info: MethodInfo = call_stack
                        .pop()
                        .context("unbalanced call stack, exit without method call")?;
                    ret.push(CallWithResult {
                        call_type: method_info.method_type,
                        method: method_info.method,
                        to: method_info.to,
                        from: method_info.from,
                        value: method_info.value,
                        gas: method_info.gas,
                        gas_used: exit_info.gas_used,
                        exit_type: exit_info.exit_type,
                        exit_data: exit_info.data,
                        exit_data_truncated: exit_info.truncated,
                    });
                }
                CallInfo::Method(info) => {
                    call_stack.push(info);
                }
            }
        }

        // final call is simulate handle ops, but is not part of the call stack
        match last_exit_info {
            CallInfo::Exit(exit_info) => {
                ret.push(CallWithResult {
                    call_type: Opcode::CALL,
                    method: SIMULATE_VALIDATION_METHOD.to_string(),
                    to: self.entry_point_address,
                    from: Address::ZERO,
                    value: None,
                    gas: 0,
                    gas_used: exit_info.gas_used,
                    exit_type: exit_info.exit_type,
                    exit_data: exit_info.data,
                    exit_data_truncated: exit_info.truncated,
                });
            }
            CallInfo::Method(info) => {
                bail!("Final call stack entry is not an exit: {info:?}")
            }
        }

        Ok(ret)
    }

    fn parse_top_call(
        top: &CallWithResult,
    ) -> anyhow::Result<Result<ValidationOutput, ValidationRevert>> {
        // A partial result can't be checked against the validation rules, so the op is rejected
        // instead of returning an error, which would fall back to unsafe simulation.
        if top.exit_data_truncated {
            return Ok(Err(ValidationRevert::EntryPoint(format!(
                "simulateValidation output exceeds the bundler trace limit of {MAX_TOP_LEVEL_EXIT_DATA_BYTES} bytes"
            ))));
        }
        match top.exit_type {
            ExitType::Revert => {
                let bytes: Bytes = hex::decode(top.exit_data.clone())
                    .context("should decode hex exit data")?
                    .into();
                Ok(Err(rundler_provider::decode_v0_7_validation_revert(&bytes)))
            }
            ExitType::Return => {
                let b = Bytes::from_hex(top.exit_data.clone())
                    .context("faled to parse exit data as hex")?;
                if let Ok(res) = ValidationResult::abi_decode(&b) {
                    Ok(Ok(res.try_into().map_err(anyhow::Error::msg)?))
                } else {
                    bail!(
                        "Failed to decode validation output of {} bytes: {}",
                        b.len(),
                        top.exit_data
                            .get(..MAX_LOGGED_EXIT_DATA_CHARS)
                            .unwrap_or(&top.exit_data)
                    );
                }
            }
        }
    }

    fn parse_tracer_out(
        &self,
        op: &UserOperation,
        tracer_out: TracerOutput,
    ) -> anyhow::Result<ContextTracerOutput> {
        let mut phases = vec![Phase::default(); 3];
        let mut factory_called_create2_twice = false;

        // Check factory
        if let Some(call_from_entry_point) = tracer_out
            .calls_from_entry_point
            .iter()
            .find(|c| c.top_level_method_sig == CREATE_SENDER_METHOD)
        {
            phases[0] = Self::parse_call_to_phase(call_from_entry_point, EntityType::Factory);
            // [OP-031] - create2 can only be called once
            if let Some(count) = call_from_entry_point.opcodes.get(&Opcode::CREATE2)
                && *count > 1
            {
                factory_called_create2_twice = true;
            }
        }

        // Check account
        if let Some(call_from_entry_point) = tracer_out
            .calls_from_entry_point
            .iter()
            .find(|c| c.top_level_method_sig == VALIDATE_USER_OP_METHOD)
        {
            phases[1] = Self::parse_call_to_phase(call_from_entry_point, EntityType::Account);
            // [OP-031] - create2 can only be called once
            if let Some(count) = call_from_entry_point.opcodes.get(&Opcode::CREATE2)
                && *count > 1
            {
                factory_called_create2_twice = true;
            }
        }

        // Check paymaster
        if let Some(call_from_entry_point) = tracer_out
            .calls_from_entry_point
            .iter()
            .find(|c| c.top_level_method_sig == VALIDATE_PAYMASTER_USER_OP_METHOD)
        {
            phases[2] = Self::parse_call_to_phase(call_from_entry_point, EntityType::Paymaster);
        }

        // Accessed contracts
        let accessed_contracts = tracer_out
            .calls_from_entry_point
            .iter()
            .flat_map(|call| call.contract_info.clone())
            .collect();

        // Associated slots
        let factory = op
            .factory()
            .map(|f| (f, format!("0x000000000000000000000000{f:x}")));
        let paymaster = op
            .paymaster()
            .map(|p| (p, format!("0x000000000000000000000000{p:x}")));
        let sender = (
            op.sender(),
            format!("0x000000000000000000000000{:x}", op.sender()),
        );

        let mut associated_slots_by_address: HashMap<Address, BTreeSet<U256>> = HashMap::new();
        for k in &tracer_out.keccak {
            if let Some((f, addr)) = &factory {
                Self::check_associated_slot(addr, *f, k, &mut associated_slots_by_address)?;
            }
            if let Some((p, addr)) = &paymaster {
                Self::check_associated_slot(addr, *p, k, &mut associated_slots_by_address)?;
            }
            Self::check_associated_slot(&sender.1, sender.0, k, &mut associated_slots_by_address)?;
        }

        Ok(ContextTracerOutput {
            phases,
            revert_data: None,
            accessed_contracts,
            associated_slots_by_address: AssociatedSlotsByAddress(associated_slots_by_address),
            factory_called_create2_twice,
            expected_storage: tracer_out.expected_storage,
        })
    }

    fn parse_call_to_phase(call: &TopLevelCallInfo, _entity_type: EntityType) -> Phase {
        // [OP-011] - banned opcodes
        // [OP-012] - tracer will not add GAS to list if followed by *CALL
        let mut forbidden_opcodes_used = vec![];
        for opcode in call.opcodes.keys() {
            if BANNED_OPCODES.contains(opcode) {
                forbidden_opcodes_used
                    .push(format!("{}:{}", call.top_level_target_address, opcode));
            }
        }

        let storage_accesses = call
            .access
            .iter()
            .map(|(address, info)| {
                let reads = info.reads.iter().map(|(slot, value)| (*slot, *value));
                let writes = info.writes.iter().map(|(slot, count)| (*slot, *count));
                (
                    *address,
                    AccessInfo {
                        reads: reads.collect(),
                        writes: writes.collect(),
                    },
                )
            })
            .collect();

        let mut forbidden_precompiles_used = vec![];
        let mut undeployed_contract_accesses = vec![];
        call.contract_info.iter().for_each(|(address, info)| {
            if info.length == 0 {
                if *address < MAX_PRECOMPILE_ADDRESS {
                    // [OP-062] - banned precompiles
                    // The tracer catches any allowed precompiles and does not add them to this list
                    forbidden_precompiles_used
                        .push(format!("{}:{}", call.top_level_target_address, *address,));
                } else {
                    // [OP-041]
                    undeployed_contract_accesses.push(*address);
                }
            }
        });

        Phase {
            forbidden_opcodes_used,
            forbidden_precompiles_used,
            storage_accesses,
            called_banned_entry_point_method: false, // set during call stack parsing
            called_non_entry_point_with_value: false, // set during call stack parsing
            // [OP-020]
            ran_out_of_gas: call.oog.unwrap_or(false),
            undeployed_contract_accesses,
            ext_code_access_info: call.ext_code_access_info.clone(),
        }
    }

    fn check_associated_slot(
        addr_str: &str,
        addr: Address,
        k: &str,
        associated_slots: &mut HashMap<Address, BTreeSet<U256>>,
    ) -> anyhow::Result<()> {
        if k.starts_with(addr_str) {
            associated_slots.entry(addr).or_default().insert(
                keccak256(Bytes::from_hex(k).context("failed to parse keccak as hex")?).into(),
            );
        }
        Ok(())
    }

    fn get_nearest_entity_phase(calls: &[CallWithResult], entities: &EntityInfos) -> usize {
        // Call stack is ordered in order in which calls complete.
        // To attribute a particular call to an entity, scan from that call forward until
        // an entity address is found.
        // If no entity address is found, attribute to the account, as the account must exist.
        calls
            .iter()
            .find_map(|c| entities.type_from_address(c.from))
            .map(entity_type_to_phase)
            .unwrap_or(1)
    }
}

fn entity_type_to_phase(entity_type: EntityType) -> usize {
    match entity_type {
        EntityType::Factory => 0,
        EntityType::Account => 1,
        EntityType::Paymaster => 2,
        EntityType::Aggregator => 1, // map aggregator to account
    }
}

fn entity_type_from_phase(phase: usize) -> Option<EntityType> {
    match phase {
        0 => Some(EntityType::Factory),
        1 => Some(EntityType::Account),
        2 => Some(EntityType::Paymaster),
        _ => None,
    }
}

impl<P, E> ValidationContextProvider<SimulateValidationTracerImpl<P, E>>
where
    P: EvmProvider,
    E: EntryPoint + SimulationProvider<UO = UserOperation>,
{
    /// Creates a new `ValidationContextProvider` for entry point v0.7 with the given provider and entry point.
    pub(crate) fn new(provider: P, entry_point: E, sim_settings: SimulationSettings) -> Self {
        Self {
            entry_point_address: *entry_point.address(),
            simulate_validation_tracer: SimulateValidationTracerImpl::new(
                provider,
                entry_point,
                sim_settings.tracer_timeout.clone(),
            ),
            sim_settings,
        }
    }
}

#[cfg(test)]
mod tests {
    use rundler_contracts::v0_7::ReturnInfo;

    use super::*;
    use crate::simulation::v0_7::tracer::ExitInfo;

    #[test]
    fn slotnum_is_a_forbidden_opcode() {
        let call: TopLevelCallInfo = serde_json::from_str(
            r#"{
                "topLevelMethodSig": "0x19822f7c",
                "topLevelTargetAddress": "0x0000000000000000000000000000000000000001",
                "opcodes": {"SLOTNUM": 1, "CLZ": 1, "DUPN": 1, "SWAPN": 1, "EXCHANGE": 1},
                "access": {},
                "contractInfo": {},
                "extCodeAccessInfo": {},
                "oog": false
            }"#,
        )
        .unwrap();

        let phase =
            ValidationContextProvider::<()>::parse_call_to_phase(&call, EntityType::Account);
        assert_eq!(
            phase.forbidden_opcodes_used,
            vec!["0x0000000000000000000000000000000000000001:SLOTNUM".to_string()]
        );
    }

    fn top_call(
        exit_type: ExitType,
        exit_data: String,
        exit_data_truncated: bool,
    ) -> CallWithResult {
        CallWithResult {
            call_type: Opcode::CALL,
            method: SIMULATE_VALIDATION_METHOD.to_string(),
            to: Address::ZERO,
            from: Address::ZERO,
            value: None,
            gas: 0,
            gas_used: 0,
            exit_type,
            exit_data,
            exit_data_truncated,
        }
    }

    fn encoded_validation_result(paymaster_context_len: usize) -> String {
        let result = ValidationResult {
            returnInfo: ReturnInfo {
                paymasterContext: vec![1u8; paymaster_context_len].into(),
                ..Default::default()
            },
            ..Default::default()
        };
        hex::encode_prefixed(ValidationResult::abi_encode(&result))
    }

    #[test]
    fn decodes_validation_result_with_large_paymaster_context() {
        let top = top_call(ExitType::Return, encoded_validation_result(2_000), false);
        let output = ValidationContextProvider::<()>::parse_top_call(&top)
            .unwrap()
            .unwrap();
        assert_eq!(output.return_info.paymaster_context.len(), 2_000);
    }

    #[test]
    fn rejects_truncated_top_level_exit() {
        for exit_type in [ExitType::Return, ExitType::Revert] {
            let top = top_call(exit_type, encoded_validation_result(10), true);
            let revert = ValidationContextProvider::<()>::parse_top_call(&top)
                .unwrap()
                .unwrap_err();
            assert!(matches!(revert, ValidationRevert::EntryPoint(_)));
        }
    }

    #[test]
    fn undecodable_result_error_is_bounded() {
        let top = top_call(
            ExitType::Return,
            format!("0x{}", "ab".repeat(10_000)),
            false,
        );
        let error = ValidationContextProvider::<()>::parse_top_call(&top)
            .unwrap_err()
            .to_string();
        assert!(error.contains("10000 bytes"));
        assert!(error.len() < MAX_LOGGED_EXIT_DATA_CHARS + 100);
    }

    #[test]
    fn exit_info_is_not_truncated_by_default() {
        let exit: ExitInfo =
            serde_json::from_str(r#"{"type": "RETURN", "gasUsed": 0, "data": "0x"}"#).unwrap();
        assert!(!exit.truncated);
    }
}

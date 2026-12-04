// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";

import "@account-abstraction/interfaces/PackedUserOperation.sol";

import {VerificationGasEstimationHelper} from "../src/VerificationGasEstimationHelper.sol";

// Exposes the result of _setPaymasterVerificationGas. The function mutates the
// user op in memory, so the harness calls it internally and returns the result.
contract VerificationGasEstimationHelperHarness is
    VerificationGasEstimationHelper
{
    function setPaymasterVerificationGas(
        PackedUserOperation memory userOp,
        uint256 gas,
        uint256 constantFee
    ) external pure returns (PackedUserOperation memory) {
        _setPaymasterVerificationGas(userOp, gas, constantFee);
        return userOp;
    }
}

contract VerificationGasEstimationHelperTest is Test {
    VerificationGasEstimationHelperHarness helper;

    address constant PAYMASTER = address(0x1234);
    bytes constant PAYMASTER_DATA = hex"deadbeefcafebabe";

    function setUp() public {
        helper = new VerificationGasEstimationHelperHarness();
    }

    function _userOp(
        uint128 paymasterVerificationGasLimit,
        uint128 paymasterPostOpGasLimit
    ) internal pure returns (PackedUserOperation memory userOp) {
        userOp.accountGasLimits = bytes32(
            (uint256(100_000) << 128) | uint256(200_000)
        );
        userOp.preVerificationGas = 50_000;
        userOp.paymasterAndData = abi.encodePacked(
            PAYMASTER,
            paymasterVerificationGasLimit,
            paymasterPostOpGasLimit,
            PAYMASTER_DATA
        );
    }

    function _expectedPaymasterAndData(
        uint128 paymasterVerificationGasLimit,
        uint128 paymasterPostOpGasLimit
    ) internal pure returns (bytes memory) {
        return
            abi.encodePacked(
                PAYMASTER,
                paymasterVerificationGasLimit,
                paymasterPostOpGasLimit,
                PAYMASTER_DATA
            );
    }

    function test_setPaymasterVerificationGas_preservesPostOpGasLimit() public {
        PackedUserOperation memory result = helper.setPaymasterVerificationGas(
            _userOp(10_000, 150_000),
            300_000,
            0
        );

        assertEq(
            result.paymasterAndData,
            _expectedPaymasterAndData(300_000, 150_000)
        );
    }

    function test_setPaymasterVerificationGas_feesIncludePostOpGasLimit() public {
        uint256 constantFee = 1 ether;
        PackedUserOperation memory result = helper.setPaymasterVerificationGas(
            _userOp(10_000, 150_000),
            300_000,
            constantFee
        );

        // vgl + cgl + pvgl + ppogl + pvg
        uint256 totalGasLimit = 100_000 + 200_000 + 300_000 + 150_000 + 50_000;
        uint256 gasFee = (constantFee + totalGasLimit - 1) / totalGasLimit;

        assertEq(
            result.paymasterAndData,
            _expectedPaymasterAndData(300_000, 150_000)
        );
        assertEq(result.gasFees, bytes32((gasFee << 128) | gasFee));
    }

    function testFuzz_setPaymasterVerificationGas_preservesPostOpGasLimit(
        uint128 paymasterVerificationGasLimit,
        uint128 paymasterPostOpGasLimit,
        uint128 guess
    ) public {
        PackedUserOperation memory result = helper.setPaymasterVerificationGas(
            _userOp(paymasterVerificationGasLimit, paymasterPostOpGasLimit),
            guess,
            0
        );

        assertEq(
            result.paymasterAndData,
            _expectedPaymasterAndData(guess, paymasterPostOpGasLimit)
        );
    }
}

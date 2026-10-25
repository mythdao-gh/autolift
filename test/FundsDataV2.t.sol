// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {Strings} from "openzeppelin-contracts/contracts/utils/Strings.sol";
import {FundsDataV2} from "../src/FundsDataV2.sol";

/// Golden-vector gate for the v2 funding-statement envelope (T-8.1): the Solidity
/// decoder must agree byte-for-byte with deploy-kit's TS encoder and the Rust
/// statement-v2 crate over test/.vectors/funds-data-v2.json (regenerate with
/// `node scripts/gen-v2-vectors.mjs`).
contract FundsDataV2Test is Test {
    string internal constant VECTORS = "test/.vectors/funds-data-v2.json";
    uint256 internal constant CASES = 6;

    function test_vectors_policy_and_ids() public {
        string memory json = vm.readFile(VECTORS);
        for (uint256 i = 0; i < CASES; i++) {
            string memory base = string.concat(".cases[", vm.toString(i), "]");
            bytes memory fundsData = vm.parseJsonBytes(json, string.concat(base, ".fundsData"));
            FundsDataV2.Policy memory expected;
            expected.advance = uint128(vm.parseJsonUint(json, string.concat(base, ".policy.advance")));
            expected.coin = vm.parseJsonAddress(json, string.concat(base, ".policy.coin"));
            expected.refund = uint128(vm.parseJsonUint(json, string.concat(base, ".policy.refund")));
            expected.reward = uint128(vm.parseJsonUint(json, string.concat(base, ".policy.reward")));
            expected.expirySeconds = uint64(vm.parseJsonUint(json, string.concat(base, ".policy.expirySeconds")));
            expected.policyId = vm.parseJsonBytes32(json, string.concat(base, ".policy.policyId"));
            expected.nonce = uint64(vm.parseJsonUint(json, string.concat(base, ".policy.nonce")));
            string memory rpId = vm.parseJsonString(json, string.concat(base, ".rpId"));
            address cell = vm.parseJsonAddress(json, string.concat(base, ".cell"));
            bytes32 wantHash = vm.parseJsonBytes32(json, string.concat(base, ".keccak256"));
            bytes32 wantId = vm.parseJsonBytes32(json, string.concat(base, ".requestId"));
            bytes32 wantChallenge = vm.parseJsonBytes32(json, string.concat(base, ".challenge"));
            string memory name = vm.parseJsonString(json, string.concat(base, ".name"));

            (bool isV2, FundsDataV2.Policy memory got, string memory gotRpId) = this.decodeExternal(fundsData);
            assertTrue(isV2, name);
            assertTrue(isV2Ok(got, expected), name);
            assertEq(gotRpId, rpId, name);
            assertEq(keccak256(fundsData), wantHash, name);

            // Guest-visible id + passkey challenge derivations, on-chain side.
            bytes32 id = keccak256(abi.encodePacked(cell, expected.nonce, fundsData));
            assertEq(id, wantId, name);
            assertEq(keccak256(abi.encodePacked(id, bytes(rpId))), wantChallenge, name);
        }
    }

    function test_templates() public {
        string memory json = vm.readFile(VECTORS);
        // 5 template vectors incl. leading-zero hashes (OZ minimal-length rendering).
        for (uint256 i = 0; i < 5; i++) {
            string memory base = string.concat(".templates[", vm.toString(i), "]");
            bytes32 blockHash = vm.parseJsonBytes32(json, string.concat(base, ".blockHash"));
            uint256 id = vm.parseJsonUint(json, string.concat(base, ".id"));
            string memory want = vm.parseJsonString(json, string.concat(base, ".statement"));
            string memory coin = id == 0 ? "Litecoin" : "Bitcoin";
            // Canonical on-chain rendering (what proposeExterns produces).
            string memory got = string.concat(
                "The following is a valid ", coin, " block hash:", Strings.toHexString(uint256(blockHash))
            );
            assertEq(got, want, coin);
        }
    }

    function test_legacy_bytes_are_not_v2() public view {
        assertFalse(this.isV2External(bytes("example.com\xff\x01"))); // legacy framing
        assertFalse(this.isV2External(hex""));
        assertFalse(this.isV2External(hex"414c54")); // "ALT"
    }

    function isV2External(bytes calldata d) external pure returns (bool) {
        return FundsDataV2.isV2(d);
    }

    function decodeExternal(bytes calldata d)
        external
        pure
        returns (bool isV2, FundsDataV2.Policy memory p, string memory rpId)
    {
        return (FundsDataV2.isV2(d), FundsDataV2.parsePolicy(d), FundsDataV2.rpIdOf(d));
    }

    function isV2Ok(FundsDataV2.Policy memory got, FundsDataV2.Policy memory expected)
        internal
        pure
        returns (bool)
    {
        return got.advance == expected.advance && got.coin == expected.coin && got.refund == expected.refund
            && got.reward == expected.reward && got.expirySeconds == expected.expirySeconds
            && got.policyId == expected.policyId && got.nonce == expected.nonce;
    }

    function test_malformed_reverts() public {
        vm.expectRevert("FundsDataV2: not ALT2");
        this.parsePolicyExternal(bytes("example.com\xff"));
        vm.expectRevert("FundsDataV2: missing separator");
        this.parsePolicyExternal(abi.encodePacked("ALT2", uint16(3), "abc", uint8(0x00), new bytes(112)));
        vm.expectRevert("FundsDataV2: truncated policy");
        this.parsePolicyExternal(abi.encodePacked("ALT2", uint16(3), "abc", uint8(0xff), new bytes(8)));
    }

    function parsePolicyExternal(bytes calldata d) external pure returns (FundsDataV2.Policy memory) {
        return FundsDataV2.parsePolicy(d);
    }
}

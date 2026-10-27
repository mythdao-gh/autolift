// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {StoreState} from "../src/StoreState.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {FundingCore} from "../src/FundingCore.sol";
import {Cell} from "../src/Cell.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

/// Steel migration gates (plan §3.6/OQ-13): with steel=true the journal carries a
/// 96-byte Steel commitment (block claim); the pure view checks (CheckSig,
/// CheckUserPubKey) were verified in-guest and are skipped on-chain. Without it every
/// check runs on-chain (fallback path stays live; zeroing the core's steelConfigId
/// re-forces it).
contract SteelTest is Test {
    Store store;
    MockRiscZeroVerifier verifier;
    address owner = makeAddr("owner");
    address coinOwner = makeAddr("coinOwner");
    bytes32 constant CFG = bytes32(uint256(0xc6f16));

    function setUp() public {
        verifier = new MockRiscZeroVerifier();
        store = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        address applyCore = address(new ApplyCore());
        FundingCore core = new FundingCore(address(store));
        vm.startPrank(owner);
        store.setApplyCore(applyCore);
        store.setFundingCore(core);
        store.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        store.setSteelConfigId(CFG);
        vm.stopPrank();
        vm.roll(100); // so blockhash(99) is available
    }

    function steelCommit(uint64 blockNumber) internal view returns (bytes memory) {
        return abi.encode(uint256(blockNumber), blockhash(blockNumber), CFG);
    }

    /// journal = actions ‖ steelCommit (96B). Actions: a CheckSig op with a garbage
    /// signature — passes with steel (in-guest verified), reverts without.
    function header() internal pure returns (bytes memory) {
        return bytes.concat("ALB1", bytes2(uint16(0)));
    }

    function badSigActions() internal pure returns (bytes memory) {
        return bytes.concat(
            hex"02", // CheckSig
            bytes20(address(0xBEEF)),
            bytes32(uint256(0x1234)),
            bytes4(uint32(3)),
            bytes3(hex"aabbcc")
        );
    }

    function test_steel_skips_onchain_checksig() public {
        bytes memory commit = steelCommit(99);
        bytes memory journal = bytes.concat(header(), badSigActions(), commit);
        // Fallback path: the bad signature fails on-chain.
        vm.expectRevert();
        store.applyActionsZK(journal, coinOwner, "seal", false);
        // Steel path: the commitment validates; the on-chain check is skipped.
        store.applyActionsZK(journal, coinOwner, "seal", true);
    }

    function test_steel_commit_digest_binding() public {
        bytes memory commit = steelCommit(99);
        bytes memory journal = bytes.concat(header(), badSigActions(), commit);
        // The proof digest covers the FULL journal (actions ‖ commitment).
        vm.expectCall(
            address(verifier),
            abi.encodeCall(verifier.verify, ("seal", bytes32(uint256(1)), sha256(journal)))
        );
        store.applyActionsZK(journal, coinOwner, "seal", true);
    }

    function test_steel_commitment_validation() public {
        bytes memory journal = bytes.concat(header(), badSigActions(), steelCommit(99));
        // Stale/forged digest.
        bytes memory bad = bytes.concat(header(), badSigActions(), abi.encode(uint256(99), bytes32(uint256(1)), CFG));
        vm.expectRevert("stale steel commitment");
        store.applyActionsZK(bad, coinOwner, "seal", true);
        // Wrong chain config id.
        bad = bytes.concat(header(), badSigActions(), abi.encode(uint256(99), blockhash(99), bytes32(uint256(0xBAD))));
        vm.expectRevert("steel config mismatch");
        store.applyActionsZK(bad, coinOwner, "seal", true);
        // Non-block claim (version != 0).
        bad = bytes.concat(header(), badSigActions(), abi.encode((uint256(1) << 240) | 99, blockhash(99), CFG));
        vm.expectRevert("not a block commitment");
        store.applyActionsZK(bad, coinOwner, "seal", true);
        // Kill switch: zeroing the config id re-forces the on-chain fallback.
        vm.prank(owner);
        store.setSteelConfigId(bytes32(0));
        vm.expectRevert("steel config mismatch");
        store.applyActionsZK(journal, coinOwner, "seal", true);
        // steel=true without a 96-byte tail.
        vm.expectRevert("no steel commitment");
        store.applyActionsZK(badSigActions(), coinOwner, "seal", true);
    }

    /// CheckUserPubKey (request-bound sub-op 0x2): skipped under steel, enforced in
    /// the fallback.
    function test_steel_skips_onchain_pubkey_check() public {
        Cell cell = Cell(payable(address(store.newCellProxy(hex"0123"))));
        bytes memory fundsData = hex"1234";
        vm.prank(address(cell)); // prank works even with code at the address
        store.requestFunds(cell, fundsData);
        bytes32 reqId = keccak256(abi.encodePacked(address(cell), uint64(0), fundsData));
        bytes memory actions = bytes.concat(
            hex"01", // request-bound
            reqId,
            keccak256(fundsData),
            hex"02", // CheckUserPubKey
            bytes32(uint256(0xDEAD)) // wrong key
        );
        bytes memory journal = bytes.concat(header(), actions, steelCommit(99));
        // Fallback: the wrong key fails on-chain.
        vm.expectRevert();
        store.applyActionsZK(bytes.concat(header(), actions), coinOwner, "seal", false);
        // Steel: in-guest verified; on-chain check skipped.
        store.applyActionsZK(journal, coinOwner, "seal", true);
    }

    function test_setSteelConfigId_only_owner() public {
        vm.expectRevert();
        store.setSteelConfigId(bytes32(uint256(1)));
    }

    function test_unwired_apply_core_fails_closed() public {
        Store bare = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        vm.prank(owner);
        bare.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        vm.expectRevert("apply core not configured");
        bare.applyActionsZK(badSigActions(), coinOwner, "seal");
    }
}

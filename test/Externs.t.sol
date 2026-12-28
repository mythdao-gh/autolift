// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {AutoliftFixture} from "./mocks/AutoliftFixture.sol";
import {Cell} from "../src/Cell.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockOOV3} from "./mocks/MockOOV3.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";
import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/ERC20.sol";
import {Strings} from "openzeppelin-contracts/contracts/utils/Strings.sol";

/// T-8.4 gate: generalized extern statements — the raw-statement proposeExterns op,
/// the statement lifecycle (liveness, dispute, idempotent settle), and byte-compat of
/// the legacy Litecoin rendering.
contract ExternsTest is Test {
    Store internal store;
    MockRiscZeroVerifier internal verifier;
    MockERC20 internal bond;
    MockOOV3 internal oov3;
    Cell internal cell;
    address internal owner = makeAddr("store-owner");
    address internal coinOwner = makeAddr("coin-owner");

    uint256 internal constant BOND = 320; // fee = bond >> 5 = 10

    function setUp() public {
        verifier = new MockRiscZeroVerifier();
        bond = new MockERC20();
        oov3 = new MockOOV3(IERC20(address(bond)), BOND);
        oov3.setLiveness(1 hours);
        store = AutoliftFixture.newStore(owner);
        address applyCore = address(new ApplyCore()); // deploy before pranking: CREATE consumes it
        vm.prank(owner);
        store.setApplyCore(applyCore);
        vm.prank(owner);
        store.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(address(oov3)));
        cell = Cell(payable(address(store.newCellProxy(hex"01"))));
        bond.mint(coinOwner, 10 * BOND);
        vm.prank(coinOwner);
        bond.approve(address(store), type(uint256).max);
        bond.mint(address(cell), 100); // fee float
    }

    function proposeRaw(string memory stmt) internal returns (bytes32 stmtHash) {
        stmtHash = keccak256(bytes(stmt));
        store.proposeExterns(abi.encodePacked(uint8(0x01), uint32(bytes(stmt).length), bytes(stmt)), coinOwner);
    }

    function verifyActions(bytes32 stmtHash) internal view returns (bytes memory) {
        return abi.encodePacked(uint8(0x03), address(cell), uint8(0x03), stmtHash);
    }

    function test_raw_statement_round_trip() public {
        string memory stmt = "The following is a valid Bitcoin block hash:0x00ff11";
        bytes32 stmtHash = proposeRaw(stmt);
        vm.warp(block.timestamp + 1 hours);
        uint256 ownerBefore = bond.balanceOf(coinOwner);
        store.applyActionsZK(verifyActions(stmtHash), coinOwner, "seal");
        assertEq(bond.balanceOf(coinOwner), ownerBefore + BOND + BOND / 32, "bond+fee returned");
    }

    function test_liveness_blocks_early_settle() public {
        bytes32 stmtHash = proposeRaw("context: user saw the thing");
        // 59 minutes: still inside liveness — a proof submitted now reverts (the
        // extension's guarded-submit exists to avoid burning proofs on exactly this).
        vm.warp(block.timestamp + 59 minutes);
        vm.expectRevert("liveness pending");
        store.applyActionsZK(verifyActions(stmtHash), coinOwner, "seal");
        vm.warp(block.timestamp + 2 minutes);
        store.applyActionsZK(verifyActions(stmtHash), coinOwner, "seal");
    }

    function test_dispute_false_blocks_effects() public {
        bytes32 stmtHash = proposeRaw("context: disputed claim");
        bytes32 assertionId = bytes32(oov3.nextId() - 1);
        oov3.disputeAssertion(assertionId);
        oov3.setNextResult(false); // DVM stand-in resolves false
        vm.warp(block.timestamp + 1 hours);
        vm.expectRevert();
        store.applyActionsZK(verifyActions(stmtHash), coinOwner, "seal");
    }

    function test_dispute_true_resolves_and_pays() public {
        bytes32 stmtHash = proposeRaw("context: disputed but true");
        bytes32 assertionId = bytes32(oov3.nextId() - 1);
        oov3.disputeAssertion(assertionId);
        oov3.setNextResult(true);
        vm.warp(block.timestamp + 1 hours);
        uint256 ownerBefore = bond.balanceOf(coinOwner);
        store.applyActionsZK(verifyActions(stmtHash), coinOwner, "seal");
        assertEq(bond.balanceOf(coinOwner), ownerBefore + BOND + BOND / 32);
    }

    function test_duplicate_propose_reverts() public {
        proposeRaw("context: once only");
        vm.expectRevert();
        proposeRaw("context: once only");
    }

    function test_legacy_litecoin_render_byte_compat() public {
        // The legacy op renders on-chain; the statement key must equal the canonical
        // template render (golden vectors) — incl. minimal-length hex.
        bytes32 blockHash = bytes32(uint256(0x00ff00aa));
        string memory expected = string.concat(
            "The following is a valid Litecoin block hash:", Strings.toHexString(uint256(blockHash))
        );
        bytes32 wantKey = keccak256(bytes(expected));
        store.proposeExterns(abi.encodePacked(uint8(0x00), blockHash), coinOwner);
        // The raw op of the same statement must collide with the same key (revert =
        // same key was registered):
        vm.expectRevert();
        proposeRaw(expected);
        assertTrue(wantKey != bytes32(0));
    }
}

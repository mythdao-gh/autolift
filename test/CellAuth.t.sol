// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {AutoliftFixture} from "./mocks/AutoliftFixture.sol";
import {ApplyCoreBatch} from "../src/ApplyCoreBatch.sol";
import {FundingCore} from "../src/FundingCore.sol";
import {Cell} from "../src/Cell.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";
import {MockAuthToken} from "@mythdao-auth/mocks/MockAuthToken.sol";

/// U-4: a smart account (autolift Cell) authorizes a token transfer via
/// ERC-1271 through the shared auth library — no ECDSA anywhere. The Cell's
/// sig is authorized via the Store's zkVM sig registry, which we drive
/// through the generated batch executor (mintSig) — dogfooding both P12 and
/// P13 at once.
contract CellAuthTest is Test {
    Store internal store;
    ApplyCoreBatch internal core;
    MockERC20 internal coin;
    MockAuthToken internal token;
    Cell internal cell;
    address internal owner = makeAddr("store-owner");
    address internal bob = makeAddr("bob");

    function setUp() public {
        MockRiscZeroVerifier verifier = new MockRiscZeroVerifier();
        coin = new MockERC20();
        token = new MockAuthToken();
        store = AutoliftFixture.newStore(owner);
        core = new ApplyCoreBatch();
        vm.startPrank(owner);
        store.setApplyCore(address(core));
        store.setFundingCore(new FundingCore(address(store)));
        store.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        vm.stopPrank();
        cell = Cell(payable(address(store.newCellProxy(hex"0123"))));
        token.mint(address(cell), 1_000);
    }

    function test_cell_1271_authorizes_transfer() public {
        bytes32 nonce = bytes32(uint256(0xbeef));
        // The authorization digest (EIP-712 over the token's domain).
        bytes32 structHash = keccak256(
            abi.encode(
                token.TRANSFER_AUTH_TYPEHASH(),
                address(cell),
                bob,
                uint256(400),
                uint256(0),
                type(uint256).max,
                nonce
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", token.domainSeparator(), structHash));

        // An arbitrary-format "signature" — the Cell's registry path accepts
        // whatever bytes the Store authorized for this (hash, cell) pair.
        bytes memory sig = hex"7856"; // stands in for the 7,856-byte SLH-DSA sig
        uint256 i = uint256(keccak256(abi.encodePacked(digest, address(cell), sig)));

        // Register the sig via the generated batch executor: program =
        // [mintSig(i)], empty policy header, no steel.
        bytes32 word;
        assembly { word := i }
        bytes memory program = bytes.concat(
            bytes1(0x00), // coin prefix: empty
            bytes1(0x00), // payoutCoin prefix: empty
            bytes1(core.DISC_MINTSIG()),
            word
        );
        bytes memory journal = bytes.concat(bytes2(uint16(0)), program);
        store.applyActionsZKBatch(journal, address(0), "seal", false);
        assertTrue(store.sig(i), "sig registered");

        // The authorized transfer verifies through the Cell's 1271.
        token.transferWithAuthorization(address(cell), bob, 400, 0, type(uint256).max, nonce, sig);
        assertEq(token.balanceOf(bob), 400);
        assertEq(token.balanceOf(address(cell)), 600);
    }

    /// An unregistered sig fails the Cell's 1271, so the auth reverts.
    function test_cell_unregistered_sig_reverts() public {
        bytes32 nonce = bytes32(uint256(0xbeef));
        bytes32 structHash = keccak256(
            abi.encode(
                token.TRANSFER_AUTH_TYPEHASH(), address(cell), bob, uint256(400), uint256(0), type(uint256).max, nonce
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", token.domainSeparator(), structHash));
        bytes memory badSig = hex"bad0";
        vm.expectRevert("auth: bad signature");
        token.transferWithAuthorization(address(cell), bob, 400, 0, type(uint256).max, nonce, badSig);
    }
}

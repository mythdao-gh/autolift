// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {StoreState} from "../src/StoreState.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {ApplyCoreBatch} from "../src/ApplyCoreBatch.sol";
import {FundingCore} from "../src/FundingCore.sol";
import {Cell} from "../src/Cell.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

/// B-6: the generated-executor batch path (Store.applyActionsZKBatch ->
/// ApplyCoreBatch) must be equivalent to the legacy ALB1 opcode stream.
contract ApplyCoreBatchTest is Test {
    bytes32 internal constant CFG = keccak256(bytes("31337/prague"));
    address internal coinOwner = makeAddr("coinOwner");
    address internal owner = makeAddr("store-owner");
    address internal constant COIN = 0x2222222222222222222222222222222222222222;

    MockRiscZeroVerifier internal verifier;
    MockERC20 internal coin;
    Store internal store;
    ApplyCoreBatch internal core;

    function setUp() public {
        verifier = new MockRiscZeroVerifier();
        MockERC20 impl = new MockERC20();
        vm.etch(COIN, address(impl).code);
        coin = MockERC20(COIN);
        store = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        core = new ApplyCoreBatch();
        FundingCore funding = new FundingCore(address(store));
        vm.startPrank(owner);
        store.setApplyCore(address(core));
        store.setFundingCore(funding);
        store.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        store.setSteelConfigId(CFG);
        vm.stopPrank();
        vm.roll(100); // so blockhash(99) is available
        coin.mint(coinOwner, 1_000_000);
        vm.prank(coinOwner);
        coin.approve(address(store), 1_000_000);
    }

    function steelCommit(uint64 blockNumber) internal view returns (bytes memory) {
        return abi.encode(uint256(blockNumber), blockhash(blockNumber), CFG);
    }

    /// The new journal drops the ALB1 magic: u16be count ‖ pairs ‖ program.
    function header0() internal pure returns (bytes memory) {
        return bytes.concat(bytes2(uint16(0)));
    }

    /// The guest-encoded golden vector: one sigCheck with a bad signature.
    function vectorProgram() internal view returns (bytes memory) {
        return vm.parseBytes(vm.readFile("test/vectors/applycorebatch.hex"));
    }

    /// The Store's literal selector must match the real one (drift pin for
    /// the import-cycle-breaking literal in Store.sol).
    function test_selector_pin() public view {
        assertEq(bytes4(keccak256("applyZKBatch(bytes,address,bytes,bool)")), ApplyCoreBatch.applyZKBatch.selector);
    }

    function test_policy_binding_and_proof_digest() public {
        bytes32 policyId = bytes32(uint256(0xab));
        bytes32 root = bytes32(uint256(2));
        vm.prank(owner);
        store.registerPolicy(policyId, root);

        bytes memory journal = bytes.concat(bytes2(uint16(1)), policyId, root, vectorProgram(), steelCommit(99));
        vm.expectCall(
            address(verifier), abi.encodeCall(verifier.verify, (bytes("seal"), bytes32(uint256(1)), sha256(journal)))
        );
        store.applyActionsZKBatch(journal, coinOwner, "seal", true);

        // Wrong root / unregistered policy / missing header all revert.
        vm.expectRevert("unknown policy root");
        store.applyActionsZKBatch(
            bytes.concat(bytes2(uint16(1)), policyId, bytes32(uint256(3)), vectorProgram(), steelCommit(99)),
            coinOwner,
            "seal",
            true
        );
        vm.expectRevert("unknown policy root");
        store.applyActionsZKBatch(
            bytes.concat(bytes2(uint16(1)), bytes32(uint256(0x99)), root, vectorProgram(), steelCommit(99)),
            coinOwner,
            "seal",
            true
        );
        vm.expectRevert("no policy header");
        store.applyActionsZKBatch(hex"", coinOwner, "seal", false);
    }

    /// The vector's bad signature: reverts on the fallback path, passes under
    /// Steel (guest-verified, on-chain check skipped).
    function test_steel_skips_onchain_sigcheck() public {
        bytes memory journal = bytes.concat(header0(), vectorProgram(), steelCommit(99));
        vm.expectRevert();
        store.applyActionsZKBatch(journal, coinOwner, "seal", false);
        store.applyActionsZKBatch(journal, coinOwner, "seal", true);
    }

    /// Settle equivalence: the legacy opcode stream and the generated program
    /// close an identical obligation with identical effects.
    function test_settle_equivalence() public {
        // --- legacy store (legacy ApplyCore) ---
        Store legacyStore = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        address legacyCore = address(new ApplyCore());
        vm.startPrank(owner);
        legacyStore.setApplyCore(legacyCore);
        legacyStore.setFundingCore(new FundingCore(address(legacyStore)));
        legacyStore.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        legacyStore.setFundingCaps(0.05 ether, 0.2 ether, 10_000);
        legacyStore.registerPolicy(bytes32(uint256(0xabababababababababababababababababababababababababababababababab)), bytes32(uint256(2)));
        vm.stopPrank();

        // --- batch store (generated executor) ---
        vm.startPrank(owner);
        store.setFundingCaps(0.05 ether, 0.2 ether, 10_000);
        store.registerPolicy(bytes32(uint256(0xabababababababababababababababababababababababababababababababab)), bytes32(uint256(2)));
        vm.stopPrank();

        // Identical requests on both stores (same cell pubkey -> same cell address).
        // Cells CREATE2 from the store address, so the two stores' cells
        // differ; each store settles its own request id.
        Cell legacyCell = Cell(payable(address(legacyStore.newCellProxy(hex"0123"))));
        Cell batchCell = Cell(payable(address(store.newCellProxy(hex"0123"))));

        bytes memory fundsData = vm.parseJsonBytes(vm.readFile("test/.vectors/funds-data-v2.json"), ".cases[0].fundsData");
        vm.deal(address(legacyStore), 1 ether);
        vm.deal(address(store), 1 ether);
        coin.mint(address(legacyStore), 1_000_000);
        coin.mint(address(store), 1_000_000);

        vm.prank(address(legacyCell));
        legacyStore.requestFunds(legacyCell, fundsData);
        vm.prank(address(batchCell));
        store.requestFunds(batchCell, fundsData);

        bytes32 legacyReqId = keccak256(abi.encodePacked(address(legacyCell), uint64(7), fundsData));
        bytes32 reqId = keccak256(abi.encodePacked(address(batchCell), uint64(7), fundsData));
        bytes32 fundsHash = keccak256(fundsData);

        // Legacy: op 0x1 (request-scoped) + sub-op 0x4 (settle).
        bytes memory legacyActions = bytes.concat(
            bytes1(0x01),
            legacyReqId,
            fundsHash,
            bytes1(0x04),
            bytes20(COIN),
            bytes16(uint128(1000)),
            bytes16(uint128(500))
        );
        bytes memory legacyJournal = bytes.concat("ALB1", bytes2(uint16(0)), legacyActions);

        // New: generated program — two empty prefix sections, then settle.
        // payoutCoin is hoisted: the settle op references prefix section 1
        // entry 0, so the payoutCoin section carries COIN.
        bytes memory program = bytes.concat(
            bytes1(0x00), // coin prefix: empty
            bytes1(0x01), // payoutCoin prefix: one entry
            bytes20(COIN),
            bytes1(core.DISC_SETTLE()),
            reqId,
            fundsHash,
            bytes1(0x00), // payoutCoin = prefix[0]
            bytes16(uint128(1000)),
            bytes16(uint128(500))
        );
        bytes memory batchJournal = bytes.concat(bytes2(uint16(0)), program);

        legacyStore.applyActionsZK(legacyJournal, coinOwner, "seal", false);
        uint256 gLegacy = vm.lastCallGas().gasTotalUsed;
        store.applyActionsZKBatch(batchJournal, coinOwner, "seal", false);
        uint256 gBatch = vm.lastCallGas().gasTotalUsed;
        // B-7 gate: the generated executor stays within 15% of the
        // hand-rolled opcode interpreter on the settle flow.
        assertLe(gBatch, (gLegacy * 115) / 100, "gas parity vs legacy");
        emit log_named_uint("legacy settle gas", gLegacy);
        emit log_named_uint("batch  settle gas", gBatch);

        FundingCore legacyFunding = legacyStore.fundingCore();
        FundingCore batchFunding = store.fundingCore();
        assertEq(legacyFunding.obligationOf(legacyReqId).status, 1, "legacy closed");
        assertEq(batchFunding.obligationOf(reqId).status, 1, "batch closed");
        assertEq(coin.balanceOf(address(legacyCell)), 1500, "legacy payout");
        assertEq(coin.balanceOf(address(batchCell)), 1500, "batch payout");
        assertEq(legacyFunding.reservedPayout(COIN), batchFunding.reservedPayout(COIN), "same reservations");
    }
}

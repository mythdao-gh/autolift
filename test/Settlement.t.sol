// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {StoreState} from "../src/StoreState.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {AutoliftFixture} from "./mocks/AutoliftFixture.sol";
import {Cell} from "../src/Cell.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockOOV3} from "./mocks/MockOOV3.sol";
import {FundingCore} from "../src/FundingCore.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";
import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {Strings} from "openzeppelin-contracts/contracts/utils/Strings.sol";

/// T-8.3 gate: settlement (Settle sub-op paying refund+reward from the Store's coin
/// holdings, atomically with the proven effects), expiry sweep with compelled native
/// recovery, and the idempotent VerifyStmt settle (canonical OOV3 re-settles revert).
contract SettlementTest is Test {
    string internal constant VECTORS = "test/.vectors/funds-data-v2.json";
    address internal constant COIN = 0x2222222222222222222222222222222222222222;

    Store internal store;
    MockRiscZeroVerifier internal verifier;
    MockERC20 internal coin;
    MockOOV3 internal oov3;
    Cell internal cell;
    address internal owner = makeAddr("store-owner");
    address internal coinOwner = makeAddr("coin-owner");
    bytes internal fundsDataBasic; // case 0: advance 0.005, refund 1000, reward 500, expiry 600s, policyId ab.., nonce 7
    bytes32 internal policyIdAb = bytes32(uint256(0xabababababababababababababababababababababababababababababababab));

    function setUp() public {
        verifier = new MockRiscZeroVerifier();
        coin = MockERC20(COIN);
        vm.etch(COIN, address(new MockERC20()).code);
        oov3 = new MockOOV3(IERC20(COIN), 320); // bond 320 ⇒ fee = bond>>5 = 10
        oov3.setLiveness(0); // immediate settlement; lifecycle liveness lives in Externs.t.sol
        store = AutoliftFixture.newStore(owner);
        address applyCore = address(new ApplyCore()); // deploy before pranking: CREATE consumes it
        vm.prank(owner);
        store.setApplyCore(applyCore);
        vm.startPrank(owner);
        store.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(address(oov3)));
        store.setFundingCore(new FundingCore(address(store)));
        store.setFundingCaps(0.05 ether, 0.2 ether, 10_000);
        store.registerPolicy(policyIdAb, bytes32(uint256(2)));
        vm.stopPrank();

        string memory json = vm.readFile(VECTORS);
        fundsDataBasic = vm.parseJsonBytes(json, ".cases[0].fundsData");
        cell = Cell(payable(address(store.newCellProxy(hex"01"))));
        vm.deal(address(store), 1 ether);
        coin.mint(address(store), 1_000_000);
    }

    function requestBasic() internal returns (bytes32 id) {
        vm.prank(address(cell));
        store.requestFunds(cell, fundsDataBasic);
        id = keccak256(abi.encodePacked(address(cell), uint64(7), fundsDataBasic));
    }

    function settleActions(bytes32 id) internal view returns (bytes memory) {
        return abi.encodePacked(
            uint8(0x01), id, keccak256(fundsDataBasic), uint8(0x04), COIN, bytes16(uint128(1000)), bytes16(uint128(500))
        );
    }

    // ── Batched proofs (one proof, many users) ─────────────────────────────

    /// Two users' settles in ONE journal/proof — the batch path amortizes the
    /// verifier call across every request in the batch (the remote-prover design).
    function test_batch_settles_two_users_one_proof() public {
        Cell cell2 = Cell(payable(address(store.newCellProxy(hex"02"))));
        vm.prank(address(cell));
        store.requestFunds(cell, fundsDataBasic);
        vm.prank(address(cell2));
        store.requestFunds(cell2, fundsDataBasic);
        bytes32 id1 = keccak256(abi.encodePacked(address(cell), uint64(7), fundsDataBasic));
        bytes32 id2 = keccak256(abi.encodePacked(address(cell2), uint64(7), fundsDataBasic));
        bytes memory journal = bytes.concat(
            "ALB1", bytes2(uint16(1)), policyIdAb, bytes32(uint256(2)),
            settleActions(id1),
            settleActions(id2)
        );
        // Exactly one proof verification covers the whole batch.
        vm.expectCall(
            address(verifier),
            abi.encodeCall(verifier.verify, (bytes("seal"), bytes32(uint256(1)), sha256(journal))),
            1
        );
        store.applyActionsZK(journal, coinOwner, "seal", false);
        assertEq(coin.balanceOf(address(cell)), 1500, "user 1 paid");
        assertEq(coin.balanceOf(address(cell2)), 1500, "user 2 paid");
        assertEq(store.fundingCore().obligationOf(id1).status, 1, "user 1 settled");
        assertEq(store.fundingCore().obligationOf(id2).status, 1, "user 2 settled");
    }

    // ── Settle sub-op ───────────────────────────────────────────────────────

    function test_settle_pays_refund_and_reward_from_store() public {
        bytes32 id = requestBasic();
        uint256 storeBefore = coin.balanceOf(address(store));
        store.applyActionsZK(settleActions(id), coinOwner, "seal");
        assertEq(coin.balanceOf(address(cell)), 1500, "cell paid refund+reward");
        assertEq(coin.balanceOf(address(store)), storeBefore - 1500, "store paid out");
        FundingCore.Obligation memory ob = store.fundingCore().obligationOf(id);
        assertEq(ob.status, 1, "settled");
        assertEq(store.fundingCore().reservedNative(), 0, "native released");
        assertEq(store.fundingCore().reservedPayout(COIN), 0, "payout released");
        assertEq(store.fundingCore().openPerCellNative(cell), 0, "cell open released");
    }

    function test_settle_mismatch_reverts() public {
        bytes32 id = requestBasic();
        bytes memory bad = abi.encodePacked(
            uint8(0x01), id, keccak256(fundsDataBasic), uint8(0x04), COIN, bytes16(uint128(1000)), bytes16(uint128(501))
        );
        vm.expectRevert("settle mismatch");
        store.applyActionsZK(bad, coinOwner, "seal");
    }

    function test_settle_requires_open() public {
        bytes32 id = requestBasic();
        store.applyActionsZK(settleActions(id), coinOwner, "seal");
        vm.expectRevert("not open");
        store.applyActionsZK(settleActions(id), coinOwner, "seal");
    }

    function test_settle_needs_request_wrapper() public {
        bytes32 id = requestBasic();
        // op 0x3 (direct cell) with sub-op 0x4 must fail — settle is request-bound.
        bytes memory bad = abi.encodePacked(
            uint8(0x03), address(cell), uint8(0x04), COIN, bytes16(uint128(1000)), bytes16(uint128(500))
        );
        vm.expectRevert("settle needs request");
        store.applyActionsZK(bad, coinOwner, "seal");
        id;
    }

    // ── Sweep ───────────────────────────────────────────────────────────────

    function test_sweep_before_expiry_reverts() public {
        bytes32 id = requestBasic();
        vm.expectRevert("not expired");
        store.sweepExpired(id);
    }

    function test_sweep_recovers_unspent_advance() public {
        bytes32 id = requestBasic();
        assertEq(address(cell).balance, 0.005 ether, "advance sitting in cell");
        uint256 storeBefore = address(store).balance;
        vm.warp(block.timestamp + 601);
        vm.expectEmit(true, false, false, true, address(store));
        emit StoreState.FundsSwept(id, 0.005 ether);
        store.sweepExpired(id);
        assertEq(address(store).balance, storeBefore + 0.005 ether, "advance recovered");
        assertEq(address(cell).balance, 0, "cell drained of advance");
        assertEq(store.fundingCore().reservedNative(), 0);
        assertEq(store.fundingCore().reservedPayout(COIN), 0);
        assertEq(store.fundingCore().obligationOf(id).status, 2, "swept");
    }

    function test_sweep_absorbs_shortfall() public {
        bytes32 id = requestBasic();
        vm.deal(address(cell), 0.001 ether); // gas burned the rest
        uint256 storeBefore = address(store).balance;
        vm.warp(block.timestamp + 601);
        vm.expectEmit(true, false, false, true, address(store));
        emit StoreState.FundsSwept(id, 0.001 ether);
        store.sweepExpired(id);
        assertEq(address(store).balance, storeBefore + 0.001 ether, "only what remains");
    }

    function test_settle_after_sweep_reverts_and_vice_versa() public {
        bytes32 id = requestBasic();
        vm.warp(block.timestamp + 601);
        store.sweepExpired(id);
        vm.expectRevert("not open");
        store.applyActionsZK(settleActions(id), coinOwner, "seal");
        vm.expectRevert("not open");
        store.sweepExpired(id);
    }

    // ── Idempotent VerifyStmt settle ────────────────────────────────────────

    function proposeLitecoinStmt(bytes32 blockHash) internal returns (bytes32 stmtHash) {
        bytes memory stmt = abi.encodePacked(
            "The following is a valid Litecoin block hash:", Strings.toHexString(uint256(blockHash))
        );
        stmtHash = keccak256(stmt);
        coin.mint(coinOwner, 320);
        vm.prank(coinOwner);
        coin.approve(address(store), 320);
        store.proposeExterns(abi.encodePacked(uint8(0x00), blockHash), coinOwner);
    }

    function verifyStmtActions(bytes32 stmtHash) internal view returns (bytes memory) {
        return abi.encodePacked(uint8(0x03), address(cell), uint8(0x03), stmtHash);
    }

    function test_verifystmt_settles_once_then_idempotent() public {
        bytes32 stmtHash = proposeLitecoinStmt(bytes32(uint256(0xbeef)));
        coin.mint(address(cell), 20); // fee float (fee = bond >> 5 = 10 per settle)
        uint256 ownerBefore = coin.balanceOf(coinOwner);

        store.applyActionsZK(verifyStmtActions(stmtHash), coinOwner, "seal");
        assertEq(coin.balanceOf(coinOwner), ownerBefore + 320 + 10, "bond+fee returned");
        assertEq(coin.balanceOf(address(cell)), 10, "fee pulled once");

        // Same statement verified again in a later stream: canonical OOV3 settle would
        // revert ("Assertion already settled"); the idempotent path just requires true.
        store.applyActionsZK(verifyStmtActions(stmtHash), coinOwner, "seal");
        assertEq(coin.balanceOf(coinOwner), ownerBefore + 330, "no second payout");
        assertEq(coin.balanceOf(address(cell)), 10, "no second fee");
    }

    function test_verifystmt_disputed_false_reverts() public {
        bytes32 stmtHash = proposeLitecoinStmt(bytes32(uint256(0xbeef)));
        bytes32 assertionId = bytes32(oov3.nextId() - 1);
        oov3.disputeAssertion(assertionId);
        oov3.setNextResult(false); // DVM stand-in: the dispute resolves false
        vm.expectRevert();
        store.applyActionsZK(verifyStmtActions(stmtHash), coinOwner, "seal");
    }
}

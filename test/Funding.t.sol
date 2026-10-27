// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {StoreState} from "../src/StoreState.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {Cell} from "../src/Cell.sol";
import {FundsDataV2} from "../src/FundsDataV2.sol";
import {FundingCore} from "../src/FundingCore.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

/// T-8.2 gate: Store funding core — v2 policy decode, caps, dual-ledger solvency,
/// advance, obligation ledger, policy registry, and the applyActionsZK overload.
/// Envelope bytes come from the golden vectors (byte-identical to TS/Rust encoders).
contract FundingTest is Test {
    string internal constant VECTORS = "test/.vectors/funds-data-v2.json";

    Store internal store;
    MockRiscZeroVerifier internal verifier;
    MockERC20 internal coin;
    Cell internal cell;

    address internal owner = makeAddr("store-owner");
    address internal stranger = makeAddr("stranger");
    address internal constant COIN = 0x2222222222222222222222222222222222222222;

    bytes internal fundsDataBasic; // case 0: advance 0.005, refund 1000, reward 500, expiry 600, policyId=ab.., nonce 7
    bytes32 internal policyIdAb = bytes32(uint256(0xabababababababababababababababababababababababababababababababab));

    function setUp() public {
        verifier = new MockRiscZeroVerifier();
        coin = new MockERC20();
        // The vectors pin coin = 0x2222…2222; etch the mock there so solvency checks
        // hit real code.
        vm.etch(COIN, address(coin).code);
        coin = MockERC20(COIN);
        store = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        address applyCore = address(new ApplyCore()); // deploy before pranking: CREATE consumes it
        vm.prank(owner);
        store.setApplyCore(applyCore);
        vm.startPrank(owner);
        store.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        store.setFundingCore(new FundingCore(address(store)));
        vm.stopPrank();

        string memory json = vm.readFile(VECTORS);
        fundsDataBasic = vm.parseJsonBytes(json, ".cases[0].fundsData");
        cell = Cell(payable(address(store.newCellProxy(hex"01"))));

        vm.deal(address(store), 1 ether);
        coin.mint(address(store), 1_000_000);
        vm.startPrank(owner);
        store.setFundingCaps(0.05 ether, 0.2 ether, 10_000);
        store.registerPolicy(policyIdAb, bytes32(uint256(2)));
        vm.stopPrank();
    }

    function idOf(bytes memory fundsData, uint64 nonce) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(address(cell), nonce, fundsData));
    }

    /// requestFunds is cell-self-call gated; drive it through a compelled Store call
    /// (the Store owns the Cell, so compelledCall == the cell calling itself here is
    /// emulated by pranking the cell).
    function request(bytes memory fundsData) internal returns (bytes32 id) {
        vm.prank(address(cell));
        store.requestFunds(cell, fundsData);
    }

    function test_v2_request_advances_and_reserves() public {
        bytes32 id = idOf(fundsDataBasic, 7);
        vm.expectEmit(true, true, false, true, address(store));
        emit StoreState.FundsAdvanced(id, cell, 0.005 ether, address(coin), 1000, 500, uint64(block.timestamp) + 600);
        uint256 cellBefore = address(cell).balance;
        request(fundsDataBasic);

        assertEq(address(cell).balance, cellBefore + 0.005 ether, "advance paid");
        FundingCore.Obligation memory ob = store.fundingCore().obligationOf(id);
        assertEq(address(payable(address(ob.cell))), address(cell), "obligation cell");
        assertEq(ob.policy.advance, 0.005 ether, "obligation advance");
        assertEq(ob.policy.coin, address(coin), "obligation coin");
        assertEq(ob.policy.refund, 1000, "obligation refund");
        assertEq(ob.policy.reward, 500, "obligation reward");
        assertEq(ob.requestedAt, uint64(block.timestamp), "obligation timestamp");
        assertEq(ob.status, 0, "obligation open");
        assertEq(store.fundingCore().reservedNative(), 0.005 ether, "native reserved");
        assertEq(store.fundingCore().reservedPayout(address(coin)), 1500, "payout reserved");
        assertEq(store.fundingCore().openPerCellNative(cell), 0.005 ether, "cell open");
        assertEq(store.requestCounter(), 1, "counter bumped");
    }

    function test_policy_id_must_be_registered() public {
        Store fresh = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        address applyCore = address(new ApplyCore());
        vm.prank(owner);
        fresh.setApplyCore(applyCore);
        vm.startPrank(owner);
        fresh.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        fresh.setFundingCore(new FundingCore(address(fresh)));
        vm.stopPrank();
        vm.prank(owner);
        fresh.setFundingCaps(1 ether, 10 ether, 10_000);
        coin.mint(address(fresh), 1_000_000);
        vm.deal(address(fresh), 1 ether);
        Cell freshCell = Cell(payable(address(fresh.newCellProxy(hex"01"))));
        vm.prank(address(freshCell));
        vm.expectRevert("unknown policy");
        fresh.requestFunds(freshCell, fundsDataBasic);
    }

    function test_registered_policy_allows_request() public {
        request(fundsDataBasic);
        assertEq(store.fundingCore().policyRoots(policyIdAb), bytes32(uint256(2)));
    }

    function test_registerPolicy_owner_only() public {
        vm.prank(stranger);
        vm.expectRevert();
        store.registerPolicy(policyIdAb, bytes32(uint256(2)));
    }

    function test_advance_cap_enforced() public {
        vm.prank(owner);
        store.setFundingCaps(0.001 ether, 0.2 ether, 10_000);
        vm.prank(address(cell));
        vm.expectRevert("advance cap");
        store.requestFunds(cell, fundsDataBasic);
    }

    function test_payout_cap_enforced() public {
        vm.prank(owner);
        store.setFundingCaps(0.05 ether, 0.2 ether, 1000); // refund+reward = 1500
        vm.prank(address(cell));
        vm.expectRevert("payout cap");
        store.requestFunds(cell, fundsDataBasic);
    }

    function test_cell_cap_enforced() public {
        vm.prank(owner);
        store.setFundingCaps(0.05 ether, 0.004 ether, 10_000);
        vm.prank(address(cell));
        vm.expectRevert("cell cap");
        store.requestFunds(cell, fundsDataBasic);
    }

    function test_native_solvency_enforced() public {
        Store poor = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        address applyCore = address(new ApplyCore());
        vm.prank(owner);
        poor.setApplyCore(applyCore);
        vm.startPrank(owner);
        poor.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        poor.setFundingCore(new FundingCore(address(poor)));
        vm.stopPrank();
        vm.prank(owner);
        poor.setFundingCaps(1 ether, 10 ether, 10_000);
        vm.prank(owner);
        poor.registerPolicy(policyIdAb, bytes32(uint256(2)));
        coin.mint(address(poor), 1_000_000);
        vm.deal(address(poor), 0.001 ether); // below the 0.005 advance
        Cell poorCell = Cell(payable(address(poor.newCellProxy(hex"01"))));
        vm.prank(address(poorCell));
        vm.expectRevert("insolvent: native");
        poor.requestFunds(poorCell, fundsDataBasic);
    }

    function test_payout_solvency_enforced() public {
        Store poor = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        address applyCore = address(new ApplyCore());
        vm.prank(owner);
        poor.setApplyCore(applyCore);
        vm.startPrank(owner);
        poor.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        poor.setFundingCore(new FundingCore(address(poor)));
        vm.stopPrank();
        vm.prank(owner);
        poor.setFundingCaps(1 ether, 10 ether, 10_000);
        vm.prank(owner);
        poor.registerPolicy(policyIdAb, bytes32(uint256(2)));
        vm.deal(address(poor), 1 ether);
        coin.mint(address(poor), 100); // below refund+reward
        Cell poorCell = Cell(payable(address(poor.newCellProxy(hex"01"))));
        vm.prank(address(poorCell));
        vm.expectRevert("insolvent: payout");
        poor.requestFunds(poorCell, fundsDataBasic);
    }

    function test_request_id_reuse_reverts() public {
        request(fundsDataBasic);
        vm.prank(address(cell));
        vm.expectRevert("request id reuse");
        store.requestFunds(cell, fundsDataBasic);
    }

    function test_legacy_request_unchanged() public {
        bytes memory legacy = bytes("example.com\xfflegacy ops");
        vm.prank(address(cell));
        vm.expectEmit(false, false, false, true, address(store));
        emit StoreState.FundsRequested(cell, legacy, 0);
        store.requestFunds(cell, legacy);
        assertEq(address(cell).balance, 0, "no advance on legacy");
        assertEq(store.fundingCore().reservedNative(), 0, "no reservation on legacy");
        assertEq(store.requestCounter(), 1, "counter bumped");
    }

    function test_cell_receives_plain_eth() public {
        // Regression gate: the Cell must accept plain ETH transfers (gas deposits).
        // (OZ Account's receive() serves this; the Multicall3 delegate fallback does not.)
        (bool ok,) = address(cell).call{value: 1 wei}("");
        assertTrue(ok);
        assertEq(address(cell).balance, 1 wei);
    }

    function test_store_receives_plain_eth() public {
        (bool ok,) = address(store).call{value: 1 wei}("");
        assertTrue(ok);
    }

    /// Policy-in-data + batching (plan §2.4 revision): the journal carries the
    /// "ALB1" header with (policyId ‖ Merkle root) pairs; each must be registered;
    /// the proof verifies against the single imageId over the whole journal.
    function test_applyActionsZK_policy_root_binding() public {
        bytes32 root = bytes32(uint256(2));
        vm.prank(owner);
        store.registerPolicy(policyIdAb, root);

        bytes memory actions = hex"";
        bytes memory journal = bytes.concat("ALB1", bytes2(uint16(1)), policyIdAb, root, actions);
        // The proof verifies against the single imageId over the FULL journal.
        vm.expectCall(
            address(verifier), abi.encodeCall(verifier.verify, (bytes("seal"), bytes32(uint256(1)), sha256(journal)))
        );
        store.applyActionsZK(journal, stranger, "seal", false);

        // Wrong root for the registered policyId reverts.
        vm.expectRevert("unknown policy root");
        store.applyActionsZK(bytes.concat("ALB1", bytes2(uint16(1)), policyIdAb, bytes32(uint256(3)), actions), stranger, "seal", false);
        // Unregistered policyId reverts.
        vm.expectRevert("unknown policy root");
        store.applyActionsZK(bytes.concat("ALB1", bytes2(uint16(1)), bytes32(uint256(0x99)), root, actions), stranger, "seal", false);
        // No header reverts.
        vm.expectRevert("not a batch journal");
        store.applyActionsZK(actions, stranger, "seal", false);
        // Empty header (count 0) works — the legacy no-policy v2 path.
        bytes memory bare = bytes.concat("ALB1", bytes2(uint16(0)));
        vm.expectCall(
            address(verifier), abi.encodeCall(verifier.verify, (bytes("seal"), bytes32(uint256(1)), sha256(bare)))
        );
        store.applyActionsZK(bare, stranger, "seal", false);
    }

    function test_setFundingCaps_owner_only() public {
        vm.prank(stranger);
        vm.expectRevert();
        store.setFundingCaps(1, 1, 1);
    }
}

/// Regression gate: the real path — the Cell calls itself (proxy → impl → owner).
/// (The mock bundler in the extension e2e executes inner calls this way.)
contract FundingSelfCallTest is FundingTest {
    function test_v2_request_via_cell_self_call() public {
        vm.prank(address(cell));
        cell.requestFunds(fundsDataBasic);
        assertEq(address(cell).balance, 0.005 ether, "advance landed via self-call");
    }
}

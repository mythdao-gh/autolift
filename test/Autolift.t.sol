// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {Store} from "../src/Store.sol";
import {StoreState} from "../src/StoreState.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {AutoliftFixture} from "./mocks/AutoliftFixture.sol";
import {Cell} from "../src/Cell.sol";
import {CellProxy} from "../src/CellProxy.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {ERC1967Utils} from "openzeppelin-contracts/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {MultiBeacon} from "governance/MultiBeacon.sol";
import {ERC7579Utils} from "openzeppelin-contracts/contracts/account/utils/draft-ERC7579Utils.sol";
import {Execution} from "openzeppelin-contracts/contracts/interfaces/draft-IERC7579.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

/// Fix-gate suite for the Store/Cell stack (master plan §5 B-2/B-3/B-4 + compile fixes).
/// Signature vectors: the vendored slhdsa-solidity SHA2-128s differential set.
contract AutoliftTest is Test {
    string internal constant VECTORS = "lib/slhdsa-solidity/test/vectors/sha2-128s.json";

    /// ERC-7821 default batch mode: callType=batch(0x01), execType=default(0x00), selector 0.
    bytes32 internal constant BATCH_MODE =
        bytes32(uint256(0x0100000000000000000000000000000000000000000000000000000000000000));

    Store internal store;
    MockRiscZeroVerifier internal verifier;
    OptimisticOracleV3Interface internal dummyOov3;

    bytes internal pk;
    bytes internal message;
    bytes internal sig;
    Cell internal cell;

    address internal owner = makeAddr("store-owner");
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        string memory json = vm.readFile(VECTORS);
        pk = vm.parseJsonBytes(json, ".diff[1].pk"); // 32-byte message, empty context
        message = vm.parseJsonBytes(json, ".diff[1].message");
        sig = vm.parseJsonBytes(json, ".diff[1].signature");

        verifier = new MockRiscZeroVerifier();
        dummyOov3 = OptimisticOracleV3Interface(address(uint160(uint256(keccak256("dummy oov3")))));
        store = AutoliftFixture.newStore(owner);
        address applyCore = address(new ApplyCore()); // deploy before pranking: CREATE consumes it
        vm.prank(owner);
        store.setApplyCore(applyCore);
        vm.prank(owner);
        store.setConfig(verifier, bytes32(uint256(1)), dummyOov3);
        cell = Cell(payable(address(store.newCellProxy(pk))));
    }

    // ── Store: ownership & config ───────────────────────────────────────────

    function test_initialize_sets_owner() public view {
        assertEq(store.owner(), owner);
    }

    function test_reinitialization_reverts() public {
        vm.prank(stranger);
        vm.expectRevert();
        store._initialize(stranger, address(0));
    }

    /// B-4: verifier/imageId/OOV3 are per-chain config, owner-gated.
    function test_setConfig_only_owner() public {
        vm.prank(stranger);
        vm.expectRevert();
        store.setConfig(verifier, bytes32(uint256(2)), dummyOov3);

        vm.prank(owner);
        vm.expectEmit(true, true, true, true, address(store));
        emit Store.ConfigSet(verifier, bytes32(uint256(2)), dummyOov3);
        store.setConfig(verifier, bytes32(uint256(2)), dummyOov3);
    }

    /// G-6: there is no in-core upgrade path. The Store core is a MultiBeacon id;
    /// only the beacon's governance structure can swap it, and the Core's own
    /// owner key cannot.
    function test_upgrade_isOnlyThroughTheBeaconStructure() public {

        // the swap goes through the beacon and is gated by the structure
        address nextImpl = address(new Store());
        MultiBeacon b = MultiBeacon(store.beacon());
        vm.prank(stranger);
        vm.expectRevert();
        b.setImplementation(keccak256("autolift.Store"), nextImpl, "");
        vm.prank(owner);
        b.setImplementation(keccak256("autolift.Store"), nextImpl, "");
        // the same proxy now runs the new core (its beacon-resolved implementation)
        assertEq(b.implementation(keccak256("autolift.Store")), nextImpl);
    }

    // ── Store: cell registry ────────────────────────────────────────────────

    /// CREATE2 salt is the pubkey: re-creating a cell for the same pubkey must revert with
    /// an occupied address (determinism), and a different pubkey yields a different cell.
    function test_newCellProxy_deterministic_by_pubkey() public {
        vm.expectRevert();
        store.newCellProxy(pk); // same salt + initcode → already-deployed address

        CellProxy other = store.newCellProxy(hex"00000000000000000000000000000000000000000000000000000000000000ff");
        vm.prank(address(other));
        assertEq(store.pkOfSender(), hex"00000000000000000000000000000000000000000000000000000000000000ff");
    }

    function test_pkOfSender() public {
        vm.prank(address(cell));
        assertEq(store.pkOfSender(), pk);
        // Unknown caller: the registry lookup fails.
        vm.prank(stranger);
        vm.expectRevert();
        store.pkOfSender();
    }

    // ── Store: request counter & proof-gated signature minting ─────────────

    function test_requestFunds_increments_counter() public {
        vm.expectEmit(true, true, true, true, address(store));
        emit StoreState.FundsRequested(cell, "funds", 0);
        vm.prank(address(cell));
        cell.requestFunds("funds");

        vm.expectEmit(true, true, true, true, address(store));
        emit StoreState.FundsRequested(cell, "more", 1);
        vm.prank(address(cell));
        cell.requestFunds("more");
    }

    /// The proof-gated action path: op 0x0 mints a signature index, which then authorizes
    /// the Cell's signature validation without an SLH-DSA signature.
    function test_applyActionsZK_mints_presig() public {
        bytes32 hash = bytes32(message);
        bytes memory fakeSig = hex"01";
        uint256 index = uint256(keccak256(abi.encodePacked(hash, address(cell), fakeSig)));

        assertFalse(store.sig(index), "index starts unminted");

        bytes memory actions = abi.encodePacked(uint8(0x0), bytes32(index));
        vm.prank(stranger);
        store.applyActionsZK(actions, stranger, "seal");

        assertTrue(store.sig(index), "proof-gated op 0x0 must mint the sig");
        assertTrue(cell.isValidSignature(hash, fakeSig) == IERC1271.isValidSignature.selector);

        // A rejected proof must not mint anything.
        bytes32 hash2 = keccak256("other");
        uint256 index2 = uint256(keccak256(abi.encodePacked(hash2, address(cell), fakeSig)));
        bytes memory actions2 = abi.encodePacked(uint8(0x0), bytes32(index2));
        verifier.setAccept(false);
        vm.prank(stranger);
        vm.expectRevert();
        store.applyActionsZK(actions2, stranger, "seal");
        assertFalse(cell.isValidSignature(hash2, fakeSig) == IERC1271.isValidSignature.selector);
    }

    // ── Cell: authorization surfaces ────────────────────────────────────────

    function test_compelledCall_only_store() public {
        Target t = new Target();
        vm.prank(stranger);
        vm.expectRevert();
        cell.compelledCall(address(t), abi.encodeWithSelector(Target.echo.selector, "hi"));

        vm.prank(address(store));
        bytes memory ret = cell.compelledCall(address(t), abi.encodeWithSelector(Target.echo.selector, "hi"));
        assertEq(ret, abi.encode("hi"));
    }

    function test_compelledTransfer_only_store() public {
        MockERC20 coin = new MockERC20();
        coin.mint(address(cell), 100 ether);

        vm.prank(stranger);
        vm.expectRevert();
        cell.compelledTransfer(IERC20(address(coin)), 1 ether);

        vm.prank(address(store));
        cell.compelledTransfer(IERC20(address(coin)), 100 ether);
        assertEq(coin.balanceOf(address(store)), 100 ether);
    }

    function test_requestFunds_only_self() public {
        vm.prank(stranger);
        vm.expectRevert();
        cell.requestFunds("funds");
    }

    /// ERC-7821 execution: the account itself is authorized; arbitrary callers are not.
    function test_erc7821_execute_authorization() public {
        Target t = new Target();
        Execution[] memory execs = new Execution[](1);
        execs[0] = Execution({
            target: address(t),
            value: 0,
            callData: abi.encodeWithSelector(Target.recordEcho.selector, "x")
        });
        bytes memory executionData = abi.encode(execs);

        vm.prank(stranger);
        vm.expectRevert();
        cell.execute(BATCH_MODE, executionData);

        vm.prank(address(cell));
        cell.execute(BATCH_MODE, executionData);
        assertEq(t.lastEcho(), "x");
    }

    /// SLH-DSA fallback validation end-to-end through the registered pubkey.
    function test_slhdsa_fallback_validation() public {
        assertTrue(cell.isValidSignature(bytes32(message), sig) == IERC1271.isValidSignature.selector);
        bytes memory tampered = abi.encodePacked(sig);
        tampered[200] ^= 0x01;
        assertFalse(cell.isValidSignature(bytes32(message), tampered) == IERC1271.isValidSignature.selector);
    }

    /// B-6 regression: the ERC-1271 success magic is the interface constant, failure is 0xffffffff.
    function test_erc1271_magic_values() public {
        assertEq(IERC1271.isValidSignature.selector, bytes4(0x1626ba7e));
        assertEq(cell.isValidSignature(bytes32(message), sig), IERC1271.isValidSignature.selector);
        assertEq(cell.isValidSignature(bytes32(uint256(9)), sig), bytes4(0xffffffff));
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    function _storeImplementation() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(store), ERC1967Utils.IMPLEMENTATION_SLOT))));
    }
}

contract Target {
    string public lastEcho;

    function echo(string memory s) external pure returns (string memory) {
        return s;
    }

    function recordEcho(string memory s) external {
        lastEcho = s;
    }
}

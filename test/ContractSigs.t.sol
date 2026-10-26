// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {Cell} from "../src/Cell.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {FundingCore} from "../src/FundingCore.sol";

/// T-8.5 gate: contract signatures across the system (plan §3.6). Every
/// signature-consuming path must be ERC-1271-ready; authority roles must work when the
/// "account" is a contract.
contract ContractSigsTest is Test {
    Store internal store;
    MockRiscZeroVerifier internal verifier;
    MockERC20 internal coin;
    Cell internal cell;
    address internal owner = makeAddr("store-owner");
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        verifier = new MockRiscZeroVerifier();
        coin = new MockERC20();
        store = Store(payable(address(new StoreProxy(address(new Store()), owner))));
        address applyCore = address(new ApplyCore()); // deploy before pranking: CREATE consumes it
        vm.prank(owner);
        store.setApplyCore(applyCore);
        vm.prank(owner);
        store.setConfig(verifier, bytes32(uint256(1)), OptimisticOracleV3Interface(makeAddr("oov3")));
        cell = Cell(payable(address(store.newCellProxy(hex"01"))));
    }

    /// top-level op 0x2: CheckSig ‖ addr(20) ‖ hash(32) ‖ len u32 ‖ sig
    function checkSigActions(address signer, bytes32 hash, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(0x02), signer, hash, uint32(sig.length), sig);
    }

    function test_contract_signer_1271_accepted() public {
        Mock1271 signer = new Mock1271();
        bytes32 hash = keccak256("cred.id || cred.user_id || user (RA-style binding)");
        signer.approveHash(hash);
        // An RA-as-smart-account signature flows through the same CheckSig op the guest
        // commits for credential registration (SignatureChecker → ERC-1271).
        store.applyActionsZK(checkSigActions(address(signer), hash, hex""), stranger, "seal");
    }

    function test_contract_signer_1271_rejected() public {
        Mock1271 signer = new Mock1271();
        bytes32 hash = keccak256("unapproved");
        vm.expectRevert();
        store.applyActionsZK(checkSigActions(address(signer), hash, hex""), stranger, "seal");
    }

    function test_eoa_signature_still_works() public {
        uint256 key = 0xA11CE;
        address eoa = vm.addr(key);
        bytes32 hash = keccak256("some digest");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        bytes memory sig = abi.encodePacked(r, s, v);
        store.applyActionsZK(checkSigActions(eoa, hash, sig), stranger, "seal");
    }

    function test_eoa_wrong_hash_reverts() public {
        uint256 key = 0xA11CE;
        address eoa = vm.addr(key);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, keccak256("right"));
        bytes memory sig = abi.encodePacked(r, s, v);
        vm.expectRevert();
        store.applyActionsZK(checkSigActions(eoa, keccak256("wrong"), sig), stranger, "seal");
    }

    function test_smart_account_coinowner_send() public {
        // coinOwner is a contract (e.g. a Safe): the Send sub-op's transferFrom works
        // because the contract approved the Store, like any allowance.
        ContractCoinOwner wallet = new ContractCoinOwner(coin, store);
        coin.mint(address(wallet), 10_000);
        bytes memory actions = abi.encodePacked(
            uint8(0x03), address(cell), uint8(0x00), address(coin), bytes32(uint256(777))
        );
        store.applyActionsZK(actions, address(wallet), "seal");
        assertEq(coin.balanceOf(address(cell)), 777, "contract coinOwner funded the cell");
    }

    function test_store_owner_can_be_a_contract() public {
        ContractAdmin admin = new ContractAdmin();
        Store governed = Store(payable(address(new StoreProxy(address(new Store()), address(admin)))));
        address applyCore = address(new ApplyCore());
        vm.prank(address(admin));
        governed.setApplyCore(applyCore);
        admin.setCore(governed, new FundingCore(address(governed)));
        admin.setCaps(governed, 1 ether, 2 ether, 3);
        assertEq(governed.fundingCore().maxPerRequestNative(), 1 ether, "contract admin set caps");
        assertEq(governed.fundingCore().maxPayoutPerRequest(), 3);
    }
}

contract Mock1271 is IERC1271 {
    mapping(bytes32 => bool) public approved;

    function approveHash(bytes32 hash) external {
        approved[hash] = true;
    }

    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return approved[hash] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

contract ContractCoinOwner {
    constructor(MockERC20 coin, Store store) {
        coin.approve(address(store), type(uint256).max);
    }
}

contract ContractAdmin {
    function setCaps(Store store, uint128 a, uint128 b, uint128 c) external {
        store.setFundingCaps(a, b, c);
    }

    function setCore(Store store, FundingCore core) external {
        store.setFundingCore(core);
    }
}

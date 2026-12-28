// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;
import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {AutoliftFixture} from "./mocks/AutoliftFixture.sol";
import {Cell} from "../src/Cell.sol";
import {CellProxy} from "../src/CellProxy.sol";
import {Vm} from "forge-std/Vm.sol";

/// Regression gate: the counterfactual Cell address the wallet predicts off-chain
/// (CREATE2 over the synced artifact) must equal what newCellProxy deploys. Catches
/// artifact/metadata drift between the compiled CellProxy and the extension's synced
/// copy (which silently broke the T-8.10 e2e after unrelated sources shifted solc
/// metadata hashes).
contract Create2Probe is Test {
    function test_create2_matches_prediction() public {
        address owner = makeAddr("owner");
        Store store = AutoliftFixture.newStore(owner);
        bytes memory pubkey = hex"d90a8504850831f19b4add2ef5a11f2613e6a1f4f0f4541f6e1d5b94744e2e63";
        CellProxy proxy = store.newCellProxy(pubkey);
        // off-chain formula: CREATE2(store, keccak256(pubkey), keccak256(CellProxy.creation ++ abi.encode(beacon, store)))
        bytes memory initCode = abi.encodePacked(type(CellProxy).creationCode, abi.encode(store.beacon(), address(store)));
        bytes32 salt = keccak256(pubkey);
        address predicted = address(uint160(uint256(keccak256(abi.encodePacked(
            bytes1(0xff), address(store), salt, keccak256(initCode))))));
        bytes memory artifactCode = vm.parseJsonBytes(vm.readFile("out/CellProxy.sol/CellProxy.json"), ".bytecode.object");
        assertEq(keccak256(type(CellProxy).creationCode), keccak256(artifactCode), "artifact drift");
        bytes memory initCodeArtifact = abi.encodePacked(artifactCode, abi.encode(store.beacon(), address(store)));
        address predictedArtifact = address(uint160(uint256(keccak256(abi.encodePacked(
            bytes1(0xff), address(store), salt, keccak256(initCodeArtifact))))));
        assertEq(address(proxy), predictedArtifact, "chain != artifact prediction");
        assertEq(address(proxy), predicted, "chain != source prediction");
    }
}

// SPDX-License-UNLICENSED
pragma solidity ^0.8.13;

import {MultiBeacon} from "governance/MultiBeacon.sol";
import {IGovernanceStructure} from "governance/IGovernanceStructure.sol";
import {OwnedStructure} from "governance/structures/OwnedStructure.sol";
import {Store} from "./Store.sol";
import {Cell} from "./Cell.sol";

/// AutoliftBeacon — builds the autolift `MultiBeacon` set (G-6): one beacon serving
/// `autolift.Store` and `autolift.Cell` (plus the id-0 IBeacon-compat answer for
/// readers that still call the no-arg `implementation()`, which is the Cell core
/// exactly as before). The bootstrap governance structure is an `OwnedStructure`
/// owned by `initialOwner`, who can hand it to a governance object.
contract AutoliftBeacon {
    bytes32 public constant STORE_ID = keccak256("autolift.Store");
    bytes32 public constant CELL_ID = keccak256("autolift.Cell");

    MultiBeacon public immutable beacon;
    OwnedStructure public immutable structure;

    constructor(address initialOwner, address storeImpl, address cellImpl) {
        structure = new OwnedStructure(address(this));
        beacon = new MultiBeacon(IGovernanceStructure(address(structure)));
        // the bootstrap structure owner is this contract during construction
        beacon.registerCore(CELL_ID, cellImpl, "");
        beacon.registerCore(STORE_ID, storeImpl, "");
        // id 0 = the Cell core (IBeacon-compat readers of the old Store)
        beacon.registerCore(bytes32(0), cellImpl, "");
        structure.transferOwnership(initialOwner);
    }
}

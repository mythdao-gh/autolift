// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;
import {GovernedProxy} from "governance/GovernedProxy.sol";

/// StoreProxy — a `GovernedProxy` over the `MultiBeacon` id `autolift.Store`
/// (G-6). The Store core is a beacon-set member; implementation swaps are the
/// beacon's governance structure's decision, not an in-core `upgrade` call.
contract StoreProxy is GovernedProxy {
    bytes32 internal constant STORE_ID = keccak256("autolift.Store");

    constructor(address beacon, address owner)
        GovernedProxy(beacon, STORE_ID, abi.encodeWithSignature("_initialize(address,address)", owner, beacon))
    {}
}

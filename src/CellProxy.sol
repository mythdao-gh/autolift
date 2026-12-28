// SPDX-License-UNLICENSED
pragma solidity ^0.8.13;
import {GovernedProxy} from "governance/GovernedProxy.sol";

/// CellProxy — a `GovernedProxy` over the `MultiBeacon` id `autolift.Cell`
/// (G-6), still salted by the pubkey (the address is CREATE2(pubkey)).
contract CellProxy is GovernedProxy {
    bytes32 internal constant CELL_ID = keccak256("autolift.Cell");

    constructor(address beacon, address store)
        GovernedProxy(beacon, CELL_ID, abi.encodeWithSignature("_initialize(address)", store))
    {}
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;
import {BeaconProxy} from "openzeppelin-contracts/contracts/proxy/beacon/BeaconProxy.sol";
import {Store} from "./Store.sol";
contract CellProxy is BeaconProxy{
    constructor(Store owner) BeaconProxy(address(owner), abi.encodeWithSignature("_initialize(address)",owner)){

    }
}
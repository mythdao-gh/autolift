// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;
import {BeaconProxy} from "openzeppelin-contracts/contracts/proxy/beacon/BeaconProxy.sol";
import {ERC1967Proxy} from "openzeppelin-contracts/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Store} from "./Store.sol";
contract StoreProxy is ERC1967Proxy{
    constructor(address implementation, address owner) ERC1967Proxy(implementation, abi.encodeWithSignature("_initialize(address)",owner)){

    }
}
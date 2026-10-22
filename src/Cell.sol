// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Account} from "openzeppelin-contracts/contracts/account/Account.sol";
import {ERC7821} from "openzeppelin-contracts/contracts/account/extensions/draft-ERC7821.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {Store} from "./Store.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

contract Cell is Account, ERC7821, IERC1271, Initializable{
    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }
    Store owner;
    function _initialize(Store owner_) external initializer{
        owner = owner_;
    }
    function compelledCall(address target, bytes calldata data) external returns (bytes memory){
        require(msg.sender == address(owner));
        (bool success, bytes memory result) = target.call(data);
        require(success);
        return result;
    }
    function compelledTransfer(IERC20 coin,uint256 n) external{
        require(msg.sender == address(owner));
        require(coin.transfer(address(owner), n))
    }
    function requestFunds(bytes calldata fundsData) external{
        require(msg.sender == address(this));
        owner.requestFunds(this,fundsData);
    }
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool){
        uint256 i = uint256(keccak256(abi.encodePacked(hash, address(this), signature)));
        return owner.sig(i);
    }
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue){
        if(_rawSignatureValidation(hash, signature))return msg.sig;
        return 0xffffffff;
    }
    function _erc7821AuthorizedExecutor(
        address caller,
        bytes32 mode,
        bytes calldata executionData
    ) internal view virtual override returns (bool) {
        return caller == address(entryPoint()) || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }
}
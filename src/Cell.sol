// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Account} from "openzeppelin-contracts/contracts/account/Account.sol";
import {ERC7821} from "openzeppelin-contracts/contracts/account/extensions/draft-ERC7821.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {Initializable} from "openzeppelin-contracts-upgradeable/contracts/proxy/utils/Initializable.sol";
import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {SLHDSA} from "slhdsa-solidity/SLHDSA.sol";
import {Store} from "./Store.sol";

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
        require(coin.transfer(address(owner), n));
    }
    /// @notice Native-currency counterpart of compelledTransfer — the sweep path
    /// (Store.sweepExpired) recovers unspent advances through it.
    function compelledTransferNative(address to, uint256 n) external{
        require(msg.sender == address(owner));
        (bool ok,) = to.call{value: n}("");
        require(ok);
    }
    function requestFunds(bytes calldata fundsData) external{
        require(msg.sender == address(this));
        owner.requestFunds(this,fundsData);
    }
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool){
        uint256 i = uint256(keccak256(abi.encodePacked(hash, address(this), signature)));
        if(owner.sig(i))return true;
        bytes memory message = new bytes(32);
        for(i = 0; i < 32; i++)message[i] = hash[i];
        if(SLHDSA.verify(0,owner.pkOfSender(),message,signature))return true;
        return false;
    }
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue){
        if(_rawSignatureValidation(hash, signature))return IERC1271.isValidSignature.selector;
        return 0xffffffff;
    }
    function _erc7821AuthorizedExecutor(
        address caller,
        bytes32 mode,
        bytes calldata executionData
    ) internal view virtual override returns (bool) {
        return caller == address(entryPoint()) || super._erc7821AuthorizedExecutor(caller, mode, executionData);
    }
    function delegate(address target, bytes calldata data) external returns (bytes memory result){
        require(msg.sender == address(this));
        bool success;
        (success, result) = target.delegatecall(data);
        require(success);
    }
    fallback() external{
        require(msg.sender == address(this) || msg.sender == address(owner));
        address _singleton = 0xcA11bde05977b3631167028862bE2a173976CA11;
        assembly{
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), _singleton, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(success) {
                revert(0, returndatasize())
            }
            return(0, returndatasize())
        }
    }
}
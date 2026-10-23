// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {SignatureChecker} from "openzeppelin-contracts/contracts/utils/cryptography/SignatureChecker.sol";
import {Strings} from "openzeppelin-contracts/contracts/utils/Strings.sol";
import {IBeacon} from "openzeppelin-contracts/contracts/proxy/beacon/IBeacon.sol";
import {Initializable} from "openzeppelin-contracts-upgradeable/contracts/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "openzeppelin-contracts-upgradeable/contracts/access/OwnableUpgradeable.sol";
import {ERC1967Utils} from "openzeppelin-contracts/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Cell} from "./Cell.sol";
import {CellProxy} from "./CellProxy.sol";
import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

contract Store is IBeacon, Initializable, OwnableUpgradeable{
    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }
    struct Request{
        bytes fundsData;
        Cell cell;
    }
    struct Id{
        bytes32 id;
        address coinOwner;
    }
    mapping(uint248 => uint256) sigs;
    mapping(bytes32 => Request) requests;
    mapping(Cell => bytes) cellPubKeys;
    IRiscZeroVerifier verifier;
    bytes32 imageId;
    uint64 requestCounter;
    OptimisticOracleV3Interface oov3;
    mapping(bytes32 => Id) stmtsToIds;
    event FundsRequested(Cell cell,bytes fundsData,uint64 ctr);


    Cell prototypeCell;
    event ConfigSet(IRiscZeroVerifier verifier, bytes32 imageId, OptimisticOracleV3Interface oov3);
    function _initialize(address owner) external initializer{
        __Ownable_init(owner);
        prototypeCell = new Cell();
    }
    /// @dev Per-chain deployment configuration (RiscZero verifier, guest image id, UMA OOv3).
    /// Mainnet defaults live in script/Deploy.s.sol; other chains are configured as their
    /// addresses are confirmed (master plan OQ-2).
    function setConfig(IRiscZeroVerifier verifier_, bytes32 imageId_, OptimisticOracleV3Interface oov3_) external onlyOwner{
        verifier = verifier_;
        imageId = imageId_;
        oov3 = oov3_;
        emit ConfigSet(verifier_, imageId_, oov3_);
    }
    function upgrade(address newStoreImplementation, bytes calldata data) external onlyOwner{
        ERC1967Utils.upgradeToAndCall(newStoreImplementation, data);
    }
    function implementation() external view returns (address){
        return address(prototypeCell);
    }
    function pkOfSender() external view returns(bytes memory pubkey){
        pubkey = cellPubKeys[Cell(payable(msg.sender))];
        require(pubkey.length != 0);
    }
    function newCellProxy(bytes calldata pubkey) external returns(CellProxy proxy){
        proxy = new CellProxy{salt:keccak256(abi.encodePacked(pubkey))}(this);
        cellPubKeys[Cell(payable(address(proxy)))] = pubkey;
    }
    function sig(uint256 i) external view returns (bool){
        return sigs[uint248(i >> 8)] >> (i & 255) & 1 == 1;
    }
    function mintSig(uint256 i) internal{
        sigs[uint248(i >> 8)] |= (1 << (i & 255));
    }
    function requestFunds(Cell cell, bytes memory fundsData) external{
        require(msg.sender == address(cell));
        bytes32 id = keccak256(abi.encodePacked(address(cell),requestCounter,fundsData));
        requests[id].cell = cell;
        requests[id].fundsData = fundsData;
        emit FundsRequested(cell,fundsData,requestCounter);
        requestCounter++;
    }
    function proposeExterns(bytes calldata externs, address coinOwner) external{
        uint256 i = 0;
        while(i < externs.length){
            uint8 op = uint8(externs[i]);
            i ++;
            bytes memory stmt;
            if(op == 0x0){
                bytes32 hash = bytes32(externs[i:i+32]);
                i += 32;
                stmt = abi.encodePacked("The following is a valid Litecoin block hash:",Strings.toHexString(uint256(hash)));
            }else{
                revert("unknown op");
            }
            require(stmtsToIds[keccak256(stmt)].id == bytes32(0));
            bytes32 id = oov3.assertTruthWithDefaults(stmt,address(this));
            OptimisticOracleV3Interface.Assertion memory assertion = oov3.getAssertion(id);
            require(assertion.currency.transferFrom(coinOwner, address(this), assertion.bond));
            stmtsToIds[keccak256(stmt)].id = id;
            stmtsToIds[keccak256(stmt)].coinOwner = coinOwner;
        }
    }
    function applyActions(bytes calldata actions, address coinOwner) internal{
        uint256 i = 0;
        while(i < actions.length){
            uint8 op = uint8(actions[i]);
            i ++;
            if(op == 0x0){
                mintSig(uint256(bytes32(actions[i:i + 32])));
                i += 32;
                continue;
            }
            if(op == 0x1 || op == 0x3){
                Cell cell;
                if(op == 0x1){
                    Request storage req = requests[bytes32(actions[i:i + 32])];
                    i += 32;
                    require(keccak256(req.fundsData) == bytes32(actions[i:i + 32]));
                    i += 32;
                    cell = req.cell;
                }else if(op == 0x3){
                    cell = Cell(payable(address(bytes20(actions[i:i+20]))));
                    i += 20;
                }
                op = uint8(actions[i]);
                i++;
                if(op == 0x0){
                    IERC20 coin = IERC20(address(bytes20(actions[i:i + 20])));
                    i += 20;
                    uint256 amount = uint256(bytes32(actions[i:i+32]));
                    i += 32;
                    require(coin.transferFrom(coinOwner,address(cell),amount));
                    continue;
                }
                if(op == 0x1){
                    address target = address(bytes20(actions[i:i + 20]));
                    i += 20;
                    uint256 j = uint256(uint32(bytes4(actions[i:i+4])));
                    i += 4;
                    bytes memory result = cell.compelledCall(target,actions[i:i+j]);
                    i += j;
                    op = uint8(actions[i]);
                    i++;
                    if(op == 0x0){
                        continue;
                    }
                    if(op == 0x1){
                        bytes32 hash = bytes32(actions[i:i+32]);
                        i += 32;
                        require(keccak256(result) == hash);
                        continue;
                    }
                    revert("unknown compelled result op");
                }
                if(op == 0x2){
                    bytes32 key = bytes32(actions[i:i + 32]);
                    i += 32;
                    require(keccak256(cellPubKeys[cell]) == key);
                    continue;
                }
                if(op == 0x3){
                    bytes32 hash = bytes32(actions[i:i+32]);
                    i += 32;
                    OptimisticOracleV3Interface.Assertion memory assertion = oov3.getAssertion(stmtsToIds[hash].id);
                    require(oov3.settleAndGetAssertionResult(stmtsToIds[hash].id));
                    uint256 fee = assertion.bond >> 5;
                    cell.compelledTransfer(assertion.currency, fee);
                    require(assertion.currency.transfer(stmtsToIds[hash].coinOwner, assertion.bond + fee));
                    continue;
                }
                revert("unknown sub-op");
            }
            if(op == 0x2){
                address addr = address(bytes20(actions[i:i+20]));
                i += 20;
                bytes32 hash = bytes32(actions[i:i+32]);
                i += 32;
                uint256 j = uint256(uint32(bytes4(actions[i:i+4])));
                i += 4;
                require(SignatureChecker.isValidSignatureNow(addr,hash,bytes(actions[i:i + j])));
                i += j;
                continue;
            }
           
            revert("unknown op");
        }
    }
    function applyActionsZK(bytes calldata actions, address coinOwner, bytes calldata proof) external{
        verifier.verify(proof,imageId,sha256(abi.encodePacked(actions)));
        applyActions(actions,coinOwner);
    }
}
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
import {FundsDataV2} from "./FundsDataV2.sol";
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
    uint64 public requestCounter;
    OptimisticOracleV3Interface oov3;
    mapping(bytes32 => Id) stmtsToIds;
    event FundsRequested(Cell cell,bytes fundsData,uint64 ctr);

    // ---- Context funding (P7; CONTEXT-FUNDING-PLAN.md §4.1). Appended storage: the
    // Store is upgradeable behind StoreProxy, so new fields go at the end. ----
    struct Obligation{
        Cell cell;
        FundsDataV2.Policy policy;
        uint64 requestedAt;
        uint8 status; // 0=Open 1=Settled 2=Swept
    }
    mapping(bytes32 => Obligation) obligations;
    uint256 public reservedNative;
    mapping(address => uint256) public reservedPayout;
    /// @notice Policy registry: policyId -> guest imageId (the guest program IS the
    /// policy engine, plan §2.4). policyId 0x0 means the default imageId.
    mapping(bytes32 => bytes32) policyImages;
    uint128 public maxPerRequestNative;
    uint128 public maxPerCellOpenNative;
    uint128 public maxPayoutPerRequest;
    mapping(Cell => uint256) public openPerCellNative;

    event FundsAdvanced(bytes32 indexed id, Cell indexed cell, uint256 advance, address coin, uint256 refund, uint256 reward, uint64 expiry);
    event FundsSettled(bytes32 indexed id, address coin, uint256 paidOut);
    event FundsSwept(bytes32 indexed id, uint256 recovered);
    event FundsCapsSet(uint128 maxPerRequestNative, uint128 maxPerCellOpenNative, uint128 maxPayoutPerRequest);
    event PolicyRegistered(bytes32 indexed policyId, bytes32 imageId);
    event PolicyRevoked(bytes32 indexed policyId);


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
    /// @notice The Store holds native ETH for gas-float advances and ERC20 coins for
    /// refund/reward payouts; anyone may seed it (funding source, plan §2.1).
    receive() external payable{}
    function setFundingCaps(uint128 maxPerRequestNative_, uint128 maxPerCellOpenNative_, uint128 maxPayoutPerRequest_) external onlyOwner{
        maxPerRequestNative = maxPerRequestNative_;
        maxPerCellOpenNative = maxPerCellOpenNative_;
        maxPayoutPerRequest = maxPayoutPerRequest_;
        emit FundsCapsSet(maxPerRequestNative_, maxPerCellOpenNative_, maxPayoutPerRequest_);
    }
    function registerPolicy(bytes32 policyId, bytes32 imageId_) external onlyOwner{
        require(policyId != bytes32(0));
        policyImages[policyId] = imageId_;
        emit PolicyRegistered(policyId, imageId_);
    }
    function revokePolicy(bytes32 policyId) external onlyOwner{
        delete policyImages[policyId];
        emit PolicyRevoked(policyId);
    }
    function policyImage(bytes32 policyId) external view returns(bytes32){
        return policyImages[policyId];
    }
    function obligationOf(bytes32 id) external view returns(Obligation memory){
        return obligations[id];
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
    /// @notice Calldata (not memory) so the v2 envelope decodes zero-copy via
    /// FundsDataV2; the Cell passes its calldata through unchanged.
    function requestFunds(Cell cell, bytes calldata fundsData) external{
        require(msg.sender == address(cell));
        bytes32 id;
        uint64 ctr = requestCounter;
        requestCounter++;
        if(FundsDataV2.isV2(fundsData)){
            FundsDataV2.Policy memory p = FundsDataV2.parsePolicy(fundsData);
            require(p.policyId == bytes32(0) || policyImages[p.policyId] != bytes32(0), "unknown policy");
            require(p.advance <= maxPerRequestNative, "advance cap");
            require(uint256(p.refund) + p.reward <= maxPayoutPerRequest, "payout cap");
            require(openPerCellNative[cell] + p.advance <= maxPerCellOpenNative, "cell cap");
            // Solvency: worst-case reservation, checked against what the Store holds
            // (plan §2.2). Native for advances; the coin for refund+reward.
            require(reservedNative + p.advance <= address(this).balance, "insolvent: native");
            require(reservedPayout[p.coin] + p.refund + p.reward <= IERC20(p.coin).balanceOf(address(this)), "insolvent: payout");
            // v2 ids are nonce-derived so clients can pre-compute the passkey
            // challenge (plan §3.2); reuse reverts.
            id = keccak256(abi.encodePacked(address(cell),p.nonce,fundsData));
            require(address(requests[id].cell) == address(0), "request id reuse");
            obligations[id] = Obligation({cell: cell, policy: p, requestedAt: uint64(block.timestamp), status: 0});
            reservedNative += p.advance;
            reservedPayout[p.coin] += uint256(p.refund) + p.reward;
            openPerCellNative[cell] += p.advance;
            requests[id].cell = cell;
            requests[id].fundsData = fundsData;
            emit FundsRequested(cell,fundsData,ctr);
            if(p.advance > 0){
                (bool ok,) = address(cell).call{value: p.advance}("");
                require(ok, "advance failed");
            }
            emit FundsAdvanced(id,cell,p.advance,p.coin,p.refund,p.reward,uint64(block.timestamp) + p.expirySeconds);
            return;
        }
        id = keccak256(abi.encodePacked(address(cell),ctr,fundsData));
        requests[id].cell = cell;
        requests[id].fundsData = fundsData;
        emit FundsRequested(cell,fundsData,ctr);
    }
    /// @notice Propose optimistic statements (op 0x0: legacy Litecoin block hash —
    /// rendered on-chain for byte-compat; op 0x1: raw statement bytes, rendered by the
    /// template registry in the guest/encoders — the Store is template-agnostic and
    /// truth is UMA's dispute game, plan §3.4). Bond pulled from coinOwner.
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
            }else if(op == 0x1){
                uint256 len = uint256(uint32(bytes4(externs[i:i+4])));
                i += 4;
                stmt = externs[i:i+len];
                i += len;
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
                bytes32 reqId;
                bool hasReq;
                if(op == 0x1){
                    reqId = bytes32(actions[i:i + 32]);
                    hasReq = true;
                    Request storage req = requests[reqId];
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
                    bytes32 assertionId = stmtsToIds[hash].id;
                    OptimisticOracleV3Interface.Assertion memory assertion = oov3.getAssertion(assertionId);
                    // Idempotent settle (canonical OOV3's settle reverts on already-
                    // settled assertions): a settled statement just requires the stored
                    // result; the bond/fee flows happen once, at settlement.
                    if(assertion.settled){
                        require(oov3.getAssertionResult(assertionId));
                        continue;
                    }
                    require(oov3.settleAndGetAssertionResult(assertionId));
                    uint256 fee = assertion.bond >> 5;
                    cell.compelledTransfer(assertion.currency, fee);
                    require(assertion.currency.transfer(stmtsToIds[hash].coinOwner, assertion.bond + fee));
                    continue;
                }
                // Settle (op 0x1 sub-op 0x4): pays the funding refund+reward in the
                // policy's coin from the Store's holdings, atomically with the proven
                // effects (plan §4.3). Amounts must equal the recorded obligation — the
                // on-chain half of "policy in ZK" (§2.4).
                if(op == 0x4){
                    require(hasReq, "settle needs request");
                    address payoutCoin = address(bytes20(actions[i:i + 20]));
                    i += 20;
                    uint128 refund_ = uint128(bytes16(actions[i:i + 16]));
                    i += 16;
                    uint128 reward_ = uint128(bytes16(actions[i:i + 16]));
                    i += 16;
                    Obligation storage ob = obligations[reqId];
                    require(ob.status == 0, "not open");
                    require(ob.policy.coin == payoutCoin && ob.policy.refund == refund_ && ob.policy.reward == reward_, "settle mismatch");
                    ob.status = 1;
                    uint256 payout = uint256(refund_) + reward_;
                    reservedPayout[payoutCoin] -= payout;
                    reservedNative -= ob.policy.advance;
                    openPerCellNative[ob.cell] -= ob.policy.advance;
                    require(IERC20(payoutCoin).transfer(address(ob.cell), payout));
                    emit FundsSettled(reqId, payoutCoin, payout);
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
    /// @notice Permissionless sweep of an expired funding obligation (plan §4.3):
    /// recovers the unspent advance (capped at the advance; shortfall absorbed) via a
    /// compelled native transfer, and releases the reservations. First-wins with the
    /// Settle sub-op on the status flag.
    function sweepExpired(bytes32 id) external{
        Obligation storage ob = obligations[id];
        require(ob.status == 0, "not open");
        require(block.timestamp >= ob.requestedAt + ob.policy.expirySeconds, "not expired");
        ob.status = 2;
        reservedPayout[ob.policy.coin] -= uint256(ob.policy.refund) + ob.policy.reward;
        reservedNative -= ob.policy.advance;
        openPerCellNative[ob.cell] -= ob.policy.advance;
        uint256 recovered;
        if(ob.policy.advance > 0){
            uint256 bal = address(ob.cell).balance;
            uint256 amt = bal < ob.policy.advance ? bal : ob.policy.advance;
            if(amt > 0){
                ob.cell.compelledTransferNative(address(this), amt);
                recovered = amt;
            }
        }
        emit FundsSwept(id, recovered);
    }
    function applyActionsZK(bytes calldata actions, address coinOwner, bytes calldata proof) external{
        verifier.verify(proof,imageId,sha256(abi.encodePacked(actions)));
        applyActions(actions,coinOwner);
    }
    /// @notice Policy-aware overload: the proof is verified against the policy's
    /// registered guest image (plan §2.4 — the guest program is the policy engine).
    function applyActionsZK(bytes32 policyId, bytes calldata actions, address coinOwner, bytes calldata proof) external{
        bytes32 img = policyId == bytes32(0) ? imageId : policyImages[policyId];
        require(img != bytes32(0), "unknown policy");
        verifier.verify(proof,img,sha256(abi.encodePacked(actions)));
        applyActions(actions,coinOwner);
    }
}
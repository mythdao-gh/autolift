// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {SignatureChecker} from "openzeppelin-contracts/contracts/utils/cryptography/SignatureChecker.sol";
import {Cell} from "./Cell.sol";
import {StoreState} from "./StoreState.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

/// ApplyCore — the ZK-apply path (proof verification + the actions interpreter),
/// executed under delegatecall from the Store so its bytecode does not count against
/// the Store's EIP-170 budget. Inherits StoreState for the exact storage layout.
/// Deployed standalone and wired via Store.setApplyCore (fail-closed when unwired).
contract ApplyCore is StoreState {
    /// @notice Runs the whole apply in Store context (delegatecall): verifies the
    /// proof over the journal, validates the Steel commitment when present, then
    /// executes the actions stream. With steel=true the journal is the actions stream
    /// with a 96-byte Steel commitment appended; the pure view checks (CheckSig,
    /// CheckUserPubKey) were verified in-guest against the committed block and their
    /// on-chain re-checks are skipped. With steel=false the journal IS the actions
    /// stream and every check runs on-chain — the fallback stays live (and is
    /// re-forced by zeroing the FundingCore's steelConfigId).
    function applyZK(bytes32 policyId, bytes calldata journal, address coinOwner, bytes calldata proof, bool steel) external {
        bytes calldata actions = journal;
        if(steel){
            require(journal.length >= 96, "no steel commitment");
            fundingCore.checkSteelCommit(journal[journal.length - 96:]);
            actions = actions[0:actions.length - 96];
        }
        // Policy-in-data (plan §2.4 revision): the guest commits the Merkle root it
        // proved the policy against as the journal's 32-byte prefix; the policyId maps
        // to the registered root here. All policies verify against the ONE imageId
        // (the guest version); policyId 0 is the legacy no-policy path (no prefix).
        if(policyId != bytes32(0)){
            require(actions.length >= 32, "no policy root");
            bytes32 root = bytes32(actions[0:32]);
            require(root != bytes32(0) && fundingCore.policyRoots(policyId) == root, "unknown policy root");
            actions = actions[32:];
        }
        verifier.verify(proof, imageId, sha256(abi.encodePacked(journal)));
        applyActions(actions, coinOwner, steel);
    }

    function mintSig(uint256 i) internal{
        sigs[uint248(i >> 8)] |= (1 << (i & 255));
    }

    function applyActions(bytes calldata actions, address coinOwner, bool steel) internal{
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
                    // Steel-verified in-guest when steel; on-chain read otherwise.
                    require(steel || keccak256(cellPubKeys[cell]) == key);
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
                    (Cell target, uint256 payout) = fundingCore.settle(reqId, payoutCoin, refund_, reward_);
                    require(IERC20(payoutCoin).transfer(address(target), payout));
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
                // Steel-verified in-guest when steel; on-chain 1271/ecrecover otherwise.
                require(steel || SignatureChecker.isValidSignatureNow(addr,hash,bytes(actions[i:i + j])));
                i += j;
                continue;
            }
           
            revert("unknown op");
        }
    }
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {SignatureChecker} from "openzeppelin-contracts/contracts/utils/cryptography/SignatureChecker.sol";
import {Cell} from "./Cell.sol";
import {ApplyCore} from "./ApplyCore.sol";
import {ApplyCoreBatchExec} from "./generated/ApplyCoreBatchExec.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

/// ApplyCoreBatch — the generated-executor apply path (PLAN batchcalls B-6).
/// Same journal framing as ApplyCore.applyZK (policy pairs preamble, optional
/// 96-byte Steel commitment suffix, one proof over sha256(journal)), but the
/// actions stream is the generated batch program from batchops.toml instead
/// of the hand-rolled opcode stream. The legacy paths stay live.
///
/// Delegatecall note: this contract executes in Store context, so the
/// per-call context (coinOwner, steelVerified) rides TRANSIENT storage
/// (tstore/tload) — never a storage slot, which would corrupt the StoreState
/// layout.
contract ApplyCoreBatch is ApplyCore, ApplyCoreBatchExec {
    // Transient slots (transient storage does not collide with StoreState).
    // slot 0: coinOwner (address), slot 1: steelActive (bool as uint).
    function _setCtx(address coinOwner, bool steel) internal {
        assembly {
            tstore(0, coinOwner)
            tstore(1, steel)
        }
    }

    function _coinOwner() internal view returns (address a) {
        assembly {
            a := tload(0)
        }
    }

    function _steelActive() internal view returns (uint256 s) {
        assembly {
            s := tload(1)
        }
    }

    /// Batch-apply over the generated program format. Journal layout:
    /// u16be policyCount ‖ (policyId ‖ merkleRoot)[count] ‖ batch program,
    /// optionally followed by the 96-byte Steel commitment.
    function applyZKBatch(bytes calldata journal, address coinOwner, bytes calldata proof, bool steel) external {
        bytes calldata body = journal;
        bool steelVerified = false;
        if (steel) {
            require(journal.length >= 96, "no steel commitment");
            fundingCore.checkSteelCommit(journal[journal.length - 96:]);
            body = journal[0:journal.length - 96];
            steelVerified = true;
        }
        require(body.length >= 2, "no policy header");
        uint256 count = uint256(uint16(bytes2(body[0:2])));
        uint256 off = 2;
        for (uint256 i; i < count; i++) {
            bytes32 policyId = bytes32(body[off:off + 32]);
            bytes32 root = bytes32(body[off + 32:off + 64]);
            off += 64;
            require(root != bytes32(0) && fundingCore.policyRoots(policyId) == root, "unknown policy root");
        }
        verifier.verify(proof, imageId, sha256(abi.encodePacked(journal)));
        _setCtx(coinOwner, steelVerified);
        _execBatch(body[off:], steelVerified);
        _setCtx(address(0), false);
    }

    function _reqCell(bytes32 reqId, bytes32 fundsHash) internal view returns (Cell) {
        Request storage req = requests[reqId];
        require(keccak256(req.fundsData) == fundsHash);
        return req.cell;
    }

    function _opMintSig(uint256 sigIndex) internal override {
        mintSig(sigIndex);
    }

    function _opReqTransfer(bytes32 reqId, bytes32 fundsHash, address coin, uint256 amount) internal override {
        Cell cell = _reqCell(reqId, fundsHash);
        require(IERC20(coin).transferFrom(_coinOwner(), address(cell), amount));
    }

    function _opCellTransfer(address cell, address coin, uint256 amount) internal override {
        require(IERC20(coin).transferFrom(_coinOwner(), cell, amount));
    }

    function _callWithResult(Cell cell, address target, bytes calldata data, bytes32 expectedResultHash) internal {
        bytes memory result = cell.compelledCall(target, data);
        if (expectedResultHash != bytes32(0)) {
            require(keccak256(result) == expectedResultHash);
        }
    }

    function _opReqCall(bytes32 reqId, bytes32 fundsHash, address target, bytes calldata data, bytes32 expectedResultHash)
        internal
        override
    {
        _callWithResult(_reqCell(reqId, fundsHash), target, data, expectedResultHash);
    }

    function _opCellCall(address cell, address target, bytes calldata data, bytes32 expectedResultHash) internal override {
        _callWithResult(Cell(payable(cell)), target, data, expectedResultHash);
    }

    function _opReqCheckKey(bytes32 reqId, bytes32 fundsHash, bytes32 key) internal view override {
        _checkKey(_reqCell(reqId, fundsHash), key);
    }

    function _opCellCheckKey(address cell, bytes32 key) internal view override {
        _checkKey(Cell(payable(cell)), key);
    }

    function _checkKey(Cell cell, bytes32 key) internal view {
        // Steel-verified in-guest when steel; on-chain read otherwise.
        require(_steelActive() == 1 || keccak256(cellPubKeys[cell]) == key);
    }

    function _settleAssertion(Cell cell, bytes32 hash) internal {
        bytes32 assertionId = stmtsToIds[hash].id;
        OptimisticOracleV3Interface.Assertion memory assertion = oov3.getAssertion(assertionId);
        // Idempotent settle: a settled statement just requires the stored result.
        if (assertion.settled) {
            require(oov3.getAssertionResult(assertionId));
            return;
        }
        require(oov3.settleAndGetAssertionResult(assertionId));
        uint256 fee = assertion.bond >> 5;
        cell.compelledTransfer(assertion.currency, fee);
        require(assertion.currency.transfer(stmtsToIds[hash].coinOwner, assertion.bond + fee));
    }

    function _opReqSettleAssertion(bytes32 reqId, bytes32 fundsHash, bytes32 hash) internal override {
        _settleAssertion(_reqCell(reqId, fundsHash), hash);
    }

    function _opCellSettleAssertion(address cell, bytes32 hash) internal override {
        _settleAssertion(Cell(payable(cell)), hash);
    }

    function _opSettle(bytes32 reqId, bytes32 fundsHash, address payoutCoin, uint128 refund, uint128 reward)
        internal
        override
    {
        Request storage req = requests[reqId];
        require(keccak256(req.fundsData) == fundsHash);
        (Cell target, uint256 payout) = fundingCore.settle(reqId, payoutCoin, refund, reward);
        require(IERC20(payoutCoin).transfer(address(target), payout));
        emit FundsSettled(reqId, payoutCoin, payout);
    }

    function _opSigCheck(address addr, bytes32 hash, bytes calldata sig) internal view override {
        // Steel-verified in-guest when steel; on-chain 1271/ecrecover otherwise.
        require(_steelActive() == 1 || SignatureChecker.isValidSignatureNow(addr, hash, sig));
    }
}

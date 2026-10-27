// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Cell} from "./Cell.sol";
import {FundsDataV2} from "./FundsDataV2.sol";

/// FundingCore — the context-funding ledger (obligations, reservations, caps, policy
/// registry), split out of the Store so both contracts stay under EIP-170's 24 KiB.
/// Only the Store mutates; reads are open. Created by Store._initialize (same pattern
/// as the cell prototype).
contract FundingCore {
    struct Obligation {
        Cell cell;
        FundsDataV2.Policy policy;
        uint64 requestedAt;
        uint8 status; // 0=Open 1=Settled 2=Swept
    }

    address public immutable store;

    mapping(bytes32 => Obligation) public obligations;
    uint256 public reservedNative;
    mapping(address => uint256) public reservedPayout;
    /// @notice Policy registry: policyId -> Merkle root of the policy set (plan §2.4
    /// revision — policies are guest input DATA, Merkle-proven to the registered root;
    /// one guest image per version serves every policy).
    mapping(bytes32 => bytes32) public policyRoots;
    uint128 public maxPerRequestNative;
    uint128 public maxPerCellOpenNative;
    uint128 public maxPayoutPerRequest;
    mapping(Cell => uint256) public openPerCellNative;
    /// @notice Steel chain-config digest (steel configID) accepted for Steel-verified
    /// view checks. 0 disables Steel mode entirely (fail-closed default; the owner can
    /// also zero it to force the on-chain verification fallback back on).
    bytes32 public steelConfigId;

    modifier onlyStore() {
        require(msg.sender == store, "only store");
        _;
    }

    constructor(address store_) {
        store = store_;
    }

    function setSteelConfigId(bytes32 configId) external onlyStore {
        steelConfigId = configId;
    }

    /// @notice Validate a Steel commitment (Steel's Solidity-compatible
    /// `Commitment`: abi.encode(uint256 id, bytes32 digest, bytes32 configID); id
    /// packs the claim version (top 16 bits; 0 = block claim) and the block number
    /// (low 64 bits)). Reverts unless it is a block claim for a recent block
    /// (blockhash-verifiable) under the configured chain config.
    function checkSteelCommit(bytes calldata steelCommit) external view {
        require(steelCommit.length == 96, "bad steel commitment");
        (uint256 id, bytes32 blockDigest, bytes32 cfg) = abi.decode(steelCommit, (uint256, bytes32, bytes32));
        require(uint16(id >> 240) == 0, "not a block commitment");
        require(cfg != 0 && cfg == steelConfigId, "steel config mismatch");
        require(blockDigest != 0 && blockhash(uint64(id)) == blockDigest, "stale steel commitment");
    }

    function setFundingCaps(uint128 a, uint128 b, uint128 c) external onlyStore {
        maxPerRequestNative = a;
        maxPerCellOpenNative = b;
        maxPayoutPerRequest = c;
    }

    function registerPolicy(bytes32 policyId, bytes32 root) external onlyStore {
        require(policyId != bytes32(0));
        policyRoots[policyId] = root;
    }

    function revokePolicy(bytes32 policyId) external onlyStore {
        delete policyRoots[policyId];
    }

    /// @notice Caps + dual-ledger solvency + obligation recording (plan §2.2/§4.2).
    /// The native solvency check takes the Store's balance as an argument (the Store
    /// holds the float; the core only accounts).
    function requestFunding(
        Cell cell,
        FundsDataV2.Policy calldata p,
        bytes32 id,
        uint256 storeNativeBalance,
        uint256 storePayoutBalance
    ) external onlyStore {
        require(p.policyId == bytes32(0) || policyRoots[p.policyId] != bytes32(0), "unknown policy");
        require(p.advance <= maxPerRequestNative, "advance cap");
        require(uint256(p.refund) + p.reward <= maxPayoutPerRequest, "payout cap");
        require(openPerCellNative[cell] + p.advance <= maxPerCellOpenNative, "cell cap");
        require(reservedNative + p.advance <= storeNativeBalance, "insolvent: native");
        require(reservedPayout[p.coin] + uint256(p.refund) + p.reward <= storePayoutBalance, "insolvent: payout");
        obligations[id] = Obligation({cell: cell, policy: p, requestedAt: uint64(block.timestamp), status: 0});
        reservedNative += p.advance;
        reservedPayout[p.coin] += uint256(p.refund) + p.reward;
        openPerCellNative[cell] += p.advance;
    }

    /// @notice The Settle sub-op's accounting: obligation equality + closure.
    function settle(
        bytes32 id,
        address coin,
        uint128 refund,
        uint128 reward
    ) external onlyStore returns (Cell cell_, uint256 payout) {
        Obligation storage ob = obligations[id];
        require(ob.status == 0, "not open");
        require(ob.policy.coin == coin && ob.policy.refund == refund && ob.policy.reward == reward, "settle mismatch");
        ob.status = 1;
        payout = uint256(refund) + reward;
        reservedPayout[coin] -= payout;
        reservedNative -= ob.policy.advance;
        openPerCellNative[ob.cell] -= ob.policy.advance;
        return (ob.cell, payout);
    }

    /// @notice Expiry sweep: releases reservations; returns the cell + advance so the
    /// Store can compel the recovery (capped at the advance; shortfall absorbed).
    function sweep(bytes32 id) external onlyStore returns (Cell cell_, uint256 advance) {
        Obligation storage ob = obligations[id];
        require(ob.status == 0, "not open");
        require(block.timestamp >= ob.requestedAt + ob.policy.expirySeconds, "not expired");
        ob.status = 2;
        reservedPayout[ob.policy.coin] -= uint256(ob.policy.refund) + ob.policy.reward;
        reservedNative -= ob.policy.advance;
        openPerCellNative[ob.cell] -= ob.policy.advance;
        return (ob.cell, ob.policy.advance);
    }

    function obligationOf(bytes32 id) external view returns (Obligation memory) {
        return obligations[id];
    }
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";
import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";

/// Minimal OOV3 mock: configurable bond/currency, a controllable settle outcome, and
/// canonical-semantics settle (reverts on already-settled — the idempotency gate the
/// Store's VerifyStmt sub-op hardens against).
contract MockOOV3 {
    IERC20 public currency;
    uint256 public bond;
    uint64 public liveness = 1 hours;
    uint256 public nextId = 1;
    bool public nextResult = true;

    mapping(bytes32 => OptimisticOracleV3Interface.Assertion) internal assertions;

    constructor(IERC20 currency_, uint256 bond_) {
        currency = currency_;
        bond = bond_;
    }

    function setNextResult(bool r) external {
        nextResult = r;
    }

    function setLiveness(uint64 l) external {
        liveness = l;
    }

    /// DVM stand-in: a disputed assertion resolves to nextResult at settle time.
    function disputeAssertion(bytes32 id) external {
        assertions[id].disputer = msg.sender;
    }

    function assertTruthWithDefaults(bytes calldata, address) external returns (bytes32) {
        bytes32 id = bytes32(nextId++);
        OptimisticOracleV3Interface.Assertion storage x = assertions[id];
        x.currency = currency;
        x.bond = bond;
        x.assertionTime = uint64(block.timestamp);
        return id;
    }

    function getAssertion(bytes32 id) external view returns (OptimisticOracleV3Interface.Assertion memory) {
        return assertions[id];
    }

    function settleAndGetAssertionResult(bytes32 id) external returns (bool) {
        require(!assertions[id].settled, "Assertion already settled");
        require(assertions[id].assertionTime != 0, "invalid assertion");
        require(block.timestamp >= assertions[id].assertionTime + liveness, "liveness pending");
        assertions[id].settled = true;
        bool result = assertions[id].disputer == address(0) ? true : nextResult;
        assertions[id].settlementResolution = result;
        return result;
    }

    function getAssertionResult(bytes32 id) external view returns (bool) {
        require(assertions[id].settled, "not settled");
        return assertions[id].settlementResolution;
    }
}

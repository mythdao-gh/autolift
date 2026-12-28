// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Initializable} from "openzeppelin-contracts-upgradeable/contracts/proxy/utils/Initializable.sol";
import {IGovernanceAuthority} from "governance/IGovernanceAuthority.sol";
import {Cell} from "./Cell.sol";
import {FundingCore} from "./FundingCore.sol";
import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

/// StoreState — the Store's complete storage layout in one base contract, shared with
/// ApplyCore so the ZK-apply path can run under delegatecall against Store storage
/// (the Store is at EIP-170's edge; applyActions lives in ApplyCore so its bytecode
/// does not count against the Store's 24 KiB). Declaration order here IS the storage
/// layout — never reorder.
abstract contract StoreState is Initializable {
    /// G-6: the config gate is an injected governance authority (a
    /// GovernanceExecutor via FutarchyStructure/Committee, or an OwnedAuthority
    /// during bootstrap). address(0) authorizes nobody — fail closed.
    address internal configAuthority;
    /// bootstrap owner: may configure only while `configAuthority == address(0)`
    address internal bootstrapOwner;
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
    mapping(Cell => bytes) public cellPubKeys;
    IRiscZeroVerifier verifier;
    bytes32 imageId;
    uint64 public requestCounter;
    OptimisticOracleV3Interface oov3;
    mapping(bytes32 => Id) stmtsToIds;

    event FundsRequested(Cell cell,bytes fundsData,uint64 ctr);
    event FundsAdvanced(bytes32 indexed id, Cell indexed cell, uint256 advance, address coin, uint256 refund, uint256 reward, uint64 expiry);
    event FundsSettled(bytes32 indexed id, address coin, uint256 paidOut);
    event FundsSwept(bytes32 indexed id, uint256 recovered);

    Cell prototypeCell;
    FundingCore public fundingCore;
    /// @notice The delegatecall target hosting the ZK-apply path (applyActions). 0
    /// fails closed (ZK applies revert until wired). Owner-set; the owner already has
    /// upgrade(), so this adds no new trust.
    address public applyCore;
}

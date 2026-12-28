// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {SignatureChecker} from "openzeppelin-contracts/contracts/utils/cryptography/SignatureChecker.sol";
import {Strings} from "openzeppelin-contracts/contracts/utils/Strings.sol";
import {IBeacon} from "openzeppelin-contracts/contracts/proxy/beacon/IBeacon.sol";
import {Initializable} from "openzeppelin-contracts-upgradeable/contracts/proxy/utils/Initializable.sol";

import {Cell} from "./Cell.sol";
import {CellProxy} from "./CellProxy.sol";
import {FundsDataV2} from "./FundsDataV2.sol";
import {FundingCore} from "./FundingCore.sol";
import {StoreState} from "./StoreState.sol";
import {IGovernanceAuthority} from "governance/IGovernanceAuthority.sol";
import {IMultiBeacon} from "governance/IMultiBeacon.sol";
import {ApplyCore} from "./ApplyCore.sol";
import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

contract Store is IBeacon, StoreState{
    bytes32 internal constant CELL_ID = keccak256("autolift.Cell");
    IMultiBeacon internal beacon_;
    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    // ---- Context funding (P7) — the ledger lives in FundingCore (the Store + core
    // both stay under EIP-170's 24 KiB that way; the core is created in _initialize). ----

    event FundsCapsSet(uint128 maxPerRequestNative, uint128 maxPerCellOpenNative, uint128 maxPayoutPerRequest);
    event PolicyRegistered(bytes32 indexed policyId, bytes32 imageId);
    event PolicyRevoked(bytes32 indexed policyId);


    event ConfigSet(IRiscZeroVerifier verifier, bytes32 imageId, OptimisticOracleV3Interface oov3);
    /// @notice The context-funding ledger (deployed separately — `new` here would
    /// embed its creation code in the Store, blowing the 24 KiB limit; the Cell
    /// prototype is embedded because the Store is the beacon).
    /// @notice Steel chain-config id lives on the FundingCore (EIP-170); 0 disables
    /// Steel mode (fail-closed default; zeroing it re-forces on-chain checks).
    event SteelConfigSet(bytes32 configId);
    function setSteelConfigId(bytes32 configId) external onlyOwner{
        fundingCore.setSteelConfigId(configId);
        emit SteelConfigSet(configId);
    }
    /// @notice Wire the delegatecall apply core (the ZK-apply path lives there — the
    /// Store is at EIP-170's edge). Fail-closed until set.
    function setApplyCore(address core) external onlyOwner{
        applyCore = core;
    }
    /// @param owner bootstrap config owner (may hand over to an authority)
    /// @param beacon the MultiBeacon serving the Store + Cell set
    function _initialize(address owner, address beacon) external initializer{
        bootstrapOwner = owner;
        beacon_ = IMultiBeacon(beacon);
    }

    /// @notice The MultiBeacon this Store+Cell set lives on.
    function beacon() external view returns (address) {
        return address(beacon_);
    }

    /// @dev kept for storage-layout stability with the old prototype slot
    function prototypeCellAddress() external view returns (address) {
        return address(prototypeCell);
    }

    /// @notice G-6: the config gate. `bootstrapOwner` while no authority is set,
    ///         then the authority object (a governance object: executor/committee).
    modifier onlyOwner() {
        address a = configAuthority;
        if (a == address(0)) {
            require(msg.sender == bootstrapOwner, "not owner");
        } else {
            (bool ok, bytes memory ret) =
                a.staticcall(abi.encodeCall(IGovernanceAuthority.isAuthorized, (address(this), msg.sender, msg.sig, msg.data)));
            require(ok && ret.length >= 32 && abi.decode(ret, (bool)), "not owner");
        }
        _;
    }

    /// @notice The bootstrap owner (0 once handed to an authority).
    function owner() external view returns (address) {
        return configAuthority == address(0) ? bootstrapOwner : address(0);
    }

    function authority() external view returns (address) {
        return configAuthority;
    }

    /// @notice Hand the config gate to a governance authority (owner-only, once).
    function setAuthority(address next) external onlyOwner {
        require(next != address(0), "zero authority");
        configAuthority = next;
    }
    function setFundingCore(FundingCore core) external onlyOwner{
        require(address(core.store()) == address(this), "core must point at this Store");
        fundingCore = core;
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
    // G-6: the in-core upgrade path is gone — the implementation is the
    // MultiBeacon's id `autolift.Store`, swapped by the beacon's governance
    // structure (never by an in-core owner key, and never by writing the
    // ERC-1967 implementation slot: a GovernedProxy reads the beacon, so such a
    // write would be a silent no-op).
    /// @notice The Store holds native ETH for gas-float advances and ERC20 coins for
    /// refund/reward payouts; anyone may seed it (funding source, plan §2.1).
    receive() external payable{}
    function setFundingCaps(uint128 a, uint128 b, uint128 c) external onlyOwner{
        fundingCore.setFundingCaps(a, b, c);
        emit FundsCapsSet(a, b, c);
    }
    function registerPolicy(bytes32 policyId, bytes32 root) external onlyOwner{
        fundingCore.registerPolicy(policyId, root);
        emit PolicyRegistered(policyId, root);
    }
    function revokePolicy(bytes32 policyId) external onlyOwner{
        fundingCore.revokePolicy(policyId);
        emit PolicyRevoked(policyId);
    }
    /// @notice The Cell core (the beacon id `autolift.Cell`) — the old
    ///         IBeacon surface kept for `CellProxy`/readers.
    function implementation() external view returns (address){
        return beacon_.implementation(CELL_ID);
    }
    function pkOfSender() external view returns(bytes memory pubkey){
        pubkey = cellPubKeys[Cell(payable(msg.sender))];
        require(pubkey.length != 0);
    }
    function newCellProxy(bytes calldata pubkey) external returns(CellProxy proxy){
        proxy = new CellProxy{salt:keccak256(abi.encodePacked(pubkey))}(address(beacon_), address(this));
        cellPubKeys[Cell(payable(address(proxy)))] = pubkey;
    }
    function sig(uint256 i) external view returns (bool){
        return sigs[uint248(i >> 8)] >> (i & 255) & 1 == 1;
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
            // v2 ids are nonce-derived so clients can pre-compute the passkey
            // challenge (plan §3.2); reuse reverts.
            id = keccak256(abi.encodePacked(address(cell),p.nonce,fundsData));
            require(address(requests[id].cell) == address(0), "request id reuse");
            // Caps + dual-ledger solvency + the obligation ledger live in the core
            // (plan §2.2/§4.2); the Store holds the funds and does the advance.
            require(address(fundingCore) != address(0), "funding not configured");
            fundingCore.requestFunding(
                cell, p, id, address(this).balance, IERC20(p.coin).balanceOf(address(this))
            );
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
    /// @notice Permissionless sweep of an expired funding obligation (plan §4.3):
    /// recovers the unspent advance (capped at the advance; shortfall absorbed) via a
    /// compelled native transfer, and releases the reservations. First-wins with the
    /// Settle sub-op on the status flag.
    function sweepExpired(bytes32 id) external{
        (Cell target, uint256 advance) = fundingCore.sweep(id);
        uint256 recovered;
        if(advance > 0){
            uint256 bal = address(target).balance;
            uint256 amt = bal < advance ? bal : advance;
            if(amt > 0){
                target.compelledTransferNative(address(this), amt);
                recovered = amt;
            }
        }
        emit FundsSwept(id, recovered);
    }
    /// @notice Legacy entry: no Steel commitment — all checks run on-chain.
    /// @notice Legacy entry: raw actions stream (v1 flows) — all checks on-chain.
    function applyActionsZK(bytes calldata actions, address coinOwner, bytes calldata proof) external{
        _viaCore(actions, coinOwner, proof, false, false);
    }
    /// @notice Batch entry (plan §2.4 revision): the journal is
    /// "ALB1" ‖ u16be count ‖ (policyId ‖ Merkle root)[count] ‖ actions, optionally
    /// followed by a 96-byte Steel commitment (steel=true). One proof settles many
    /// users' requests; each policy pair must be registered; with a valid Steel
    /// commitment the pure view checks (CheckSig, CheckUserPubKey) were verified
    /// in-guest and are skipped on-chain — the fallback stays live with steel=false
    /// (and is re-forced by zeroing the core's steelConfigId).
    function applyActionsZK(bytes calldata journal, address coinOwner, bytes calldata proof, bool steel) external{
        _viaCore(journal, coinOwner, proof, steel, true);
    }
    /// @notice Generated-executor batch entry (batchcalls B-6): same journal framing
    /// as the ALB1 batch entry minus the magic — u16be count ‖ (policyId ‖ root)[count]
    /// ‖ batch program (batchops.toml-generated format) ‖ optional Steel commitment.
    function applyActionsZKBatch(bytes calldata journal, address coinOwner, bytes calldata proof, bool steel) external{
        address core = applyCore;
        require(core != address(0), "apply core not configured");
        // Selector kept literal (pinned by ApplyCoreBatch.t.sol) to avoid the
        // Store -> ApplyCoreBatch -> Cell -> Store import cycle.
        (bool ok, bytes memory ret) = core.delegatecall(
            abi.encodeWithSelector(bytes4(keccak256("applyZKBatch(bytes,address,bytes,bool)")), journal, coinOwner, proof, steel)
        );
        if(!ok){
            assembly { revert(add(ret, 32), mload(ret)) }
        }
    }
    function _viaCore(bytes calldata journal, address coinOwner, bytes calldata proof, bool steel, bool batch) internal{
        address core = applyCore;
        // Fail closed: delegatecall to an unset address would succeed vacuously.
        require(core != address(0), "apply core not configured");
        (bool ok, bytes memory ret) = core.delegatecall(
            batch
                ? abi.encodeWithSelector(ApplyCore.applyZK.selector, journal, coinOwner, proof, steel)
                : abi.encodeWithSelector(ApplyCore.applyZKLegacy.selector, journal, coinOwner, proof)
        );
        if(!ok){
            assembly { revert(add(ret, 32), mload(ret)) }
        }
    }
    /// @dev The ZK-apply path runs in ApplyCore under delegatecall (EIP-170 — the
    /// actions interpreter does not fit in the Store alongside the funding surface).
}

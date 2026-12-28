// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Script} from "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";
import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";
import {FundingCore} from "../src/FundingCore.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {Store} from "../src/Store.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {AutoliftBeacon} from "../src/AutoliftBeacon.sol";
import {Cell} from "../src/Cell.sol";

/// Deploys Store behind StoreProxy(implementation, OWNER) and configures the
/// per-chain proof/oracle stack.
///
/// OWNER — Store upgrade authority and the only account that can setConfig.
///         Recommended: a Safe or another multisig the deploy key only
///         participates in. Empty/unset means the broadcaster.
///
/// Per-chain config (OQ-2: mainnet defaults below; other chains as addresses are
/// confirmed). RISC_ZERO_VERIFIER defaults to RiscZeroVerifierRouter mainnet;
/// UMA_OOV3 to OptimisticOracleV3 mainnet. IMAGE_ID is the batch-proof guest's
/// image id — build crates/batch-proof-risc0 to produce it; required with CONFIG=1.
///
/// CONFIG=1 runs setConfig(verifier, imageId, oov3) after deployment (owner-only,
/// so it must run from the owner when OWNER is external).
contract DeployScript is Script {
    // Ethereum mainnet (chain 1) — RiscZeroVerifierRouter, UMA OptimisticOracleV3.
    address internal constant MAINNET_RISC_ZERO_VERIFIER = 0x8EaB2D97Dfce405A1692a21b3ff3A172d593D319;
    address internal constant MAINNET_UMA_OOV3 = 0xfb55F43fB9F48F63f9269DB7Dde3BbBe1ebDC0dE;

    function run() external returns (StoreProxy proxy) {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        string memory ownerText = vm.envOr("OWNER", string(""));
        address owner = bytes(ownerText).length == 0 ? vm.addr(deployerKey) : vm.parseAddress(ownerText);
        require(owner != address(0), "OWNER must not be the zero address");
        bool config = vm.envOr("CONFIG", false);
        bytes32 imageId = bytes32(vm.envOr("IMAGE_ID", bytes32(0)));
        address verifierOverride = vm.envOr("RISC_ZERO_VERIFIER", address(0));
        address oov3Override = vm.envOr("UMA_OOV3", address(0));
        return runWith(owner, config, imageId, verifierOverride, oov3Override);
    }

    /// Direct entrypoint: same deployment, explicit parameters. Used by tests and
    /// programmatic callers (zero overrides select the mainnet defaults).
    function runWith(
        address owner,
        bool config,
        bytes32 imageId,
        address verifierOverride,
        address oov3Override
    ) public returns (StoreProxy proxy) {
        require(owner != address(0), "OWNER must not be the zero address");
        // setConfig is owner-only and lives in Configure.s.sol: an unconfigured Store
        // refuses applyActionsZK, and configuration must be signed by the owner's own
        // key (e.g. through the Safe), not the deploy key. `config` here only flips
        // the reminder log.
        if (config) {
            console2.log("reminder: run script/Configure.s.sol from the owner before applyActionsZK");
        }

        vm.startBroadcast();

        Store implementation = new Store();
        AutoliftBeacon ab = new AutoliftBeacon(owner, address(implementation), address(new Cell()));
        proxy = new StoreProxy(address(ab.beacon()), owner);
        // The funding ledger deploys against the proxy address; the owner wires it with
        // setFundingCore (alongside setConfig — Configure.s.sol, owner-signed).
        FundingCore core = new FundingCore(address(proxy));
        // The ZK-apply path (delegatecall target — EIP-170); the owner wires it with
        // setApplyCore. Unwired, applyActionsZK fails closed.
        ApplyCore applyCore = new ApplyCore();

        vm.stopBroadcast();

        if (owner.code.length != 0) {
            console2.log("owner is a contract (e.g. a Safe); make sure its signers control it");
        }
        if (!config) {
            console2.log("setConfig not run: call setConfig(verifier, imageId, oov3) from the owner before applyActionsZK");
        }
        console2.log("Store implementation", address(implementation));
        console2.log("Store proxy", address(proxy));
        console2.log("FundingCore", address(core));
        console2.log("ApplyCore", address(applyCore));
        console2.log("owner", owner);
        console2.log("owner must call setFundingCore(fundingCore) before v2 funding requests work");
        console2.log("owner must call setApplyCore(applyCore) before any applyActionsZK works");
    }
}

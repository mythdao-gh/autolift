// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Script} from "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";
import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";
import {Store} from "../src/Store.sol";

/// Owner-only per-chain configuration: setConfig(verifier, imageId, oov3). Run from
/// the OWNER key (or as an owner transaction through the Safe).
///
/// STORE    — the StoreProxy address.
/// IMAGE_ID — the batch-proof guest's image id (build crates/batch-proof-risc0).
/// RISC_ZERO_VERIFIER / UMA_OOV3 — zero/empty selects the mainnet defaults below;
///            other chains as addresses are confirmed (master plan OQ-2).
contract ConfigureScript is Script {
    // Ethereum mainnet (chain 1) — RiscZeroVerifierRouter, UMA OptimisticOracleV3.
    address public constant MAINNET_RISC_ZERO_VERIFIER = 0x8EaB2D97Dfce405A1692a21b3ff3A172d593D319;
    address public constant MAINNET_UMA_OOV3 = 0xfb55F43fB9F48F63f9269DB7Dde3BbBe1ebDC0dE;

    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address store = vm.envAddress("STORE");
        string memory imageIdText = vm.envOr("IMAGE_ID", string(""));
        bytes32 imageId = bytes(imageIdText).length == 0 ? bytes32(0) : vm.parseBytes32(imageIdText);
        address verifier = vm.envOr("RISC_ZERO_VERIFIER", MAINNET_RISC_ZERO_VERIFIER);
        address oov3 = vm.envOr("UMA_OOV3", MAINNET_UMA_OOV3);
        require(imageId != bytes32(0), "IMAGE_ID required (build the batch-proof guest)");
        require(verifier.code.length != 0, "RISC_ZERO_VERIFIER has no code on this chain");
        require(oov3.code.length != 0, "UMA_OOV3 has no code on this chain");

        vm.startBroadcast(deployerKey);
        Store(payable(store)).setConfig(IRiscZeroVerifier(verifier), imageId, OptimisticOracleV3Interface(oov3));
        vm.stopBroadcast();

        console2.log("configured", store);
        console2.log("verifier", verifier);
        console2.log("oov3", oov3);
    }
}

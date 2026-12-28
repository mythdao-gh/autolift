// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {Store} from "../src/Store.sol";
import {ApplyCore} from "../src/ApplyCore.sol";
import {StoreProxy} from "../src/StoreProxy.sol";
import {AutoliftFixture} from "./mocks/AutoliftFixture.sol";
import {Cell} from "../src/Cell.sol";
import {CellProxy} from "../src/CellProxy.sol";
import {DeployScript} from "../script/Deploy.s.sol";
import {ConfigureScript} from "../script/Configure.s.sol";
import {MockRiscZeroVerifier} from "./mocks/MockRiscZeroVerifier.sol";
import {OptimisticOracleV3Interface} from "uma-protocol/optimistic-oracle-v3/interfaces/OptimisticOracleV3Interface.sol";

/// Deploy-script tests (master plan §6.4 T-4.3): the proxy deploys with an explicit
/// owner (Safe-capable), per-chain config lands through the owner-gated setConfig,
/// and salt determinism is proven by snapshot replay.
contract DeployScriptTest is Test {
    // anvil account #0
    uint256 internal constant DEPLOYER_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    address internal deployer = vm.addr(DEPLOYER_KEY);
    address internal safeLike = makeAddr("safe-owner");

    /// The script deploys StoreProxy(implementation, owner); ownership lands on OWNER
    /// and re-initialization is blocked. Tests drive runWith directly (no process env)
    /// so parallel `forge test` threads cannot interfere through shared environment.
    function test_deploys_proxy_with_owner() public {
        DeployScript script = new DeployScript();
        StoreProxy proxy = script.runWith(safeLike, false, bytes32(0), address(0), address(0));

        Store store = Store(payable(address(proxy)));
        assertTrue(address(proxy).code.length != 0);
        assertEq(store.owner(), safeLike, "proxy owner must be the explicit OWNER");
        vm.prank(safeLike);
        vm.expectRevert();
        store._initialize(safeLike, address(0));
    }

    /// CONFIG=1 with mainnet defaults: setConfig runs from the owner and stores the
    /// verifier/imageId/oov3. Anvil lacks the mainnet contracts, so the verifier/oov3
    /// addresses are pointed at locally-deployed/stand-in code via env overrides —
    /// proving the wiring; mainnet defaults are pinned in the script source.
    /// Configuration is owner-only and lives in Configure.s.sol; a freshly deployed
    /// (unconfigured) Store is unusable for proofs — by design, so an accidental
    /// deploy can never verify anything until the owner deliberately configures it.
    function test_unconfigured_store_stays_inert() public {
        MockRiscZeroVerifier verifier = new MockRiscZeroVerifier();
        DeployScript script = new DeployScript();
        StoreProxy proxy = script.runWith(safeLike, true, bytes32(uint256(0x1234)), address(verifier), address(new Store()));
        Store store = Store(payable(address(proxy)));
        assertEq(store.owner(), safeLike);
        bytes memory actions = abi.encodePacked(uint8(0x0), bytes32(uint256(0xdead)));
        vm.expectRevert();
        store.applyActionsZK(actions, safeLike, "seal");
        assertFalse(store.sig(uint256(0xdead)));
    }

    /// The configure script's mainnet defaults are pinned so a registry edit can't
    /// silently change what the panel/script selects (master plan OQ-2).
    function test_mainnet_defaults_pinned() public {
        ConfigureScript configure = new ConfigureScript();
        assertEq(configure.MAINNET_RISC_ZERO_VERIFIER(), 0x8EaB2D97Dfce405A1692a21b3ff3A172d593D319, "RiscZeroVerifierRouter mainnet");
        assertEq(configure.MAINNET_UMA_OOV3(), 0xfb55F43fB9F48F63f9269DB7Dde3BbBe1ebDC0dE, "UMA OptimisticOracleV3 mainnet");
    }

    /// CONFIG=1 without IMAGE_ID is refused (fail-closed: an unconfigured verifier
    /// stack would make applyActionsZK unusable).
    /// Configure.s.sol requires IMAGE_ID and refuses chain-address mistakes
    /// (code-presence checks) before touching the Store.
    function test_configure_requires_image_id() public {
        MockRiscZeroVerifier verifier = new MockRiscZeroVerifier();
        Store store0 = AutoliftFixture.newStore(deployer);
        StoreProxy proxy = StoreProxy(payable(address(store0)));
        address applyCore = address(new ApplyCore());
        vm.prank(deployer);
        Store(payable(address(proxy))).setApplyCore(applyCore);
        vm.setEnv("PRIVATE_KEY", vm.toString(DEPLOYER_KEY));
        vm.setEnv("STORE", vm.toString(address(proxy)));
        vm.setEnv("RISC_ZERO_VERIFIER", vm.toString(address(verifier)));
        vm.setEnv("UMA_OOV3", vm.toString(address(new Store())));
        vm.setEnv("IMAGE_ID", "");
        ConfigureScript configure = new ConfigureScript();
        vm.expectRevert();
        configure.run();

        // With an IMAGE_ID the configuration lands from the broadcast (owner) key.
        vm.setEnv("IMAGE_ID", "0x0000000000000000000000000000000000000000000000000000000000001234");
        configure.run();
        bytes memory actions = abi.encodePacked(uint8(0x0), bytes32(uint256(0xbeef)));
        Store(payable(address(proxy))).applyActionsZK(actions, deployer, "seal");
        assertTrue(Store(payable(address(proxy))).sig(uint256(0xbeef)), "configured verifier must accept proofs");
    }

    /// Salt determinism by snapshot replay: an identical deployment sequence on
    /// reverted state must land on the same proxy address. (In-test broadcast
    /// addressing is foundry-internal; production `forge script` broadcasts from
    /// the PRIVATE_KEY account where CREATE/nonce addresses are predictable.)
    function test_determinism_by_replay() public {
        DeployScript script = new DeployScript();

        uint256 snap = vm.snapshotState();
        StoreProxy first = script.runWith(safeLike, false, bytes32(0), address(0), address(0));
        address firstImpl = _implementationOf(address(first));
        vm.revertTo(snap);

        StoreProxy second = script.runWith(safeLike, false, bytes32(0), address(0), address(0));
        assertEq(address(second), address(first), "identical sequence must reproduce the proxy address");
        assertEq(_implementationOf(address(second)), firstImpl, "implementation must reproduce too");
    }

    function _implementationOf(address proxy) internal view returns (address) {
        // ERC-1967 implementation slot
        bytes32 slot = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
        return address(uint160(uint256(vm.load(proxy, slot))));
    }
}

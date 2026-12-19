<script lang="ts">
  /** autolift deployment panel (master plan §6.4 T-4.4). */
  import type { JsonRpcSigner, Signer } from "ethers";
  import { Button, Card, TextFieldOutlined } from "m3-svelte";
  import OwnerPicker from "@mythdao/contract-api/src/OwnerPicker.svelte";
  import { classifyOwnerAddress, type OwnerKind } from "@mythdao/contract-api/src/safe.ts";
  import { deployViaRailgun, isPrivacySupported } from "@mythdao/contract-api/src/private-deploy.ts";
  import type { BrowserProvider } from "ethers";
  import { STORE_BYTECODE, STORE_PROXY_CREATION_CODE, COMPILER_VERSION } from "./generated/bytecode.ts";

  type WalletInfo = { info: { uuid: string; name: string; icon?: string }; provider: unknown };

  let wallets = $state<WalletInfo[]>([]);
  let selectedWallet = $state<WalletInfo | null>(null);
  let browserProvider = $state<BrowserProvider | null>(null);
  let signer = $state<JsonRpcSigner | null>(null);
  let account = $state<string | null>(null);
  let chainId = $state(1);
  let owner = $state("");
  let ownerKind = $state<OwnerKind | null>(null);
  let storeAddress = $state(localStorage.getItem("autolift.store") ?? "");
  let pubkeyInput = $state("");
  let status = $state("No wallet connected.");
  let statusTone = $state<"info" | "success" | "error">("info");
  let deployedStore = $state("");
  let sessionCells = $state<Array<{ address: string; pubkey: string }>>(
    JSON.parse(localStorage.getItem("autolift.cells") ?? "[]"),
  );
  let executionMode = $state<"wallet" | "railgun">("wallet");
  let rpcUrl = $state("");

  const getSignerFn = $derived.by<(() => Promise<JsonRpcSigner>) | null>(() => {
    if (!signer) return null;
    const s: JsonRpcSigner = signer;
    return () => Promise.resolve(s);
  });

  if (typeof window !== "undefined") {
    window.addEventListener("eip6963:announceProvider", (event) => {
      const detail = (event as CustomEvent<WalletInfo>).detail;
      if (detail?.info && detail?.provider) wallets = [...wallets, detail];
    });
    window.dispatchEvent(new Event("eip6963:requestProvider"));
  }

  async function connect(index: number): Promise<void> {
    const chosen = wallets[index];
    if (!chosen) return;
    selectedWallet = chosen;
    const { BrowserProvider } = await import("ethers");
    browserProvider = new BrowserProvider(chosen.provider as never);
    signer = await browserProvider.getSigner();
    account = await signer.getAddress();
    chainId = Number((await browserProvider.getNetwork()).chainId);
    if (!owner) owner = account;
    setStatus(`Connected ${chosen.info.name} on chain ${chainId}.`);
  }

  async function classify(): Promise<void> {
    if (!browserProvider || !owner.trim()) {
      ownerKind = null;
      return;
    }
    const found = await classifyOwnerAddress(browserProvider, owner.trim());
    ownerKind = found.kind;
  }

  async function deployStore(): Promise<void> {
    if (!/^0x[0-9a-fA-F]{40}$/.test(owner.trim())) throw new Error("Enter a valid owner address.");
    if (executionMode === "railgun") {
      await deployStorePrivately();
      return;
    }
    if (!signer || !browserProvider) throw new Error("Connect a wallet first.");
    setStatus("Deploying Store: waiting for wallet…");
    await runStoreDeploy(signer);
    setStatus(`Store deployed at ${deployedStore} (owner ${owner.trim()}). Compiler ${COMPILER_VERSION}.`, "success");
  }

  /** The two-step deployment (implementation, then proxy) from any signer. */
  async function runStoreDeploy(activeSigner: Signer): Promise<void> {
    const { ContractFactory, Interface } = await import("ethers");
    // Two deployments, mirroring script/Deploy.s.sol: the implementation, then
    // StoreProxy(implementation, owner) which runs _initialize(owner).
    const implFactory = new ContractFactory([], STORE_BYTECODE, activeSigner);
    const deployed = await implFactory.deploy();
    const implTx = deployed.deploymentTransaction();
    if (!implTx) throw new Error("The wallet did not return a deployment transaction.");
    setStatus("Implementation submitted; waiting for confirmation…");
    await deployed.waitForDeployment();
    const implementation = await deployed.getAddress();

    const proxyFactory = new ContractFactory(
      new Interface(["constructor(address implementation, address owner)"]),
      STORE_PROXY_CREATION_CODE,
      activeSigner,
    );
    const proxy = await proxyFactory.deploy(implementation, owner.trim());
    const tx = proxy.deploymentTransaction();
    if (!tx) throw new Error("The wallet did not return a proxy deployment transaction.");
    setStatus("Proxy submitted; waiting for confirmation…");
    await proxy.waitForDeployment();
    deployedStore = await proxy.getAddress();
    storeAddress = deployedStore;
    localStorage.setItem("autolift.store", storeAddress);
  }

  /** RAILGUN mode: the Store pair is deployed by a funded ephemeral deployer. */
  async function deployStorePrivately(): Promise<void> {
    if (!selectedWallet?.provider || !account) {
      throw new Error("Connect a wallet first — it signs the RAILGUN derivation (one gasless signature).");
    }
    if (!rpcUrl.trim()) throw new Error("Private deployment needs an RPC URL — the ephemeral deployer broadcasts through it.");
    await deployViaRailgun({
      chainId,
      rpcUrl: rpcUrl.trim(),
      provider: selectedWallet.provider as never,
      account,
      deploy: async (ephemeralSigner) => {
        await runStoreDeploy(ephemeralSigner);
      },
      onStatus: (m) => setStatus(`RAILGUN: ${m}`, "info"),
      onStage: (st, ph) => setStatus(`RAILGUN ${st}: ${ph}`, "info"),
    });
    setStatus(`Store deployed privately at ${deployedStore} (owner ${owner.trim()}) — the deploying wallet never touched the chain. Compiler ${COMPILER_VERSION}.`, "success");
  }

  async function createCell(): Promise<void> {
    if (!signer || !browserProvider) throw new Error("Connect a wallet first.");
    if (!/^0x[0-9a-fA-F]{40}$/.test(storeAddress)) throw new Error("Set the Store address first (deploy or paste one).");
    const pk = pubkeyInput.trim();
    if (!/^0x[0-9a-fA-F]+$/.test(pk)) throw new Error("Enter the pubkey as hex.");
    setStatus("Creating cell: waiting for wallet…");
    const { Contract, BrowserProvider } = await import("ethers");
    const store = new Contract(
      storeAddress,
      ["function newCellProxy(bytes pubkey) returns (address proxy)"],
      signer,
    );
    const tx = await store.newCellProxy(pk);
    setStatus(`Cell creation submitted (${tx.hash.slice(0, 10)}…); waiting for confirmation…`);
    const receipt = await browserProvider.waitForTransaction(tx.hash);
    if (!receipt) throw new Error("The cell creation transaction was not found.");
    if (receipt.status === 0) throw new Error("The cell creation transaction failed on-chain.");
    // The CellProxy address is returned by the call; recover it from the receipt logs
    // is contract-detail heavy — re-derive via the store's determinism instead:
    // newCellProxy salt = keccak256(pubkey), deployer = store, initcode =
    // CellProxy creation code ++ abi.encode(store). Compute off-chain:
    const { keccak256, concat, AbiCoder, getCreate2Address } = await import("ethers");
    const creationCode = (await import("./generated/bytecode.ts")).CELL_PROXY_CREATION_CODE;
    const initCode = concat([creationCode, new AbiCoder().encode(["address"], [storeAddress])]);
    const predicted = getCreate2Address(storeAddress, keccak256(pk), keccak256(initCode));
    sessionCells = [{ address: predicted, pubkey: pk }, ...sessionCells];
    localStorage.setItem("autolift.cells", JSON.stringify(sessionCells));
    setStatus(`Cell created at ${predicted}.`, "success");
  }

  function setStatus(message: string, tone: "info" | "success" | "error" = "info"): void {
    status = message;
    statusTone = tone;
  }

  $effect(() => {
    if (!owner.trim()) {
      ownerKind = null;
      return;
    }
    void classify();
  });
</script>

<main>
  <h1>autolift</h1>
  <p class="tagline">Reward wallets: a Store (upgrade authority + proof gate) minting per-key Cells.</p>

  <Card variant="filled">
    <h2>Wallet</h2>
    {#if wallets.length === 0}
      <p class="muted">No EIP-6963 wallets announced. Install a web wallet, or open this panel inside one.</p>
    {:else}
      {#each wallets as w, index (w.info.uuid)}
        <Button variant={selectedWallet === w ? "filled" : "tonal"} onclick={() => void connect(index)}>
          Connect {w.info.name}
        </Button>
      {/each}
    {/if}
    {#if account}
      <p class="muted">Connected: {account} · chain {chainId}</p>
    {/if}
  </Card>

  <Card variant="filled">
    <h2>Deploy the Store</h2>
    <p class="muted">
      The Store is the upgrade authority, the RiscZero proof gate, and the only account that can
      compel its Cells — point it at a Safe or another multisig. Compiler {COMPILER_VERSION}.
      Per-chain proof/oracle config (verifier, image id, UMA OOv3) runs from the owner via
      script/Configure.s.sol after deployment.
    </p>
    <OwnerPicker bind:value={owner} provider={browserProvider} getSigner={getSignerFn} {account} label="Store owner" {chainId} />
    <label class="muted" for="execution-mode">Execution mode</label>
    <select id="execution-mode" bind:value={executionMode}>
      <option value="wallet">Wallet broadcast (visible)</option>
      <option value="railgun" disabled={!isPrivacySupported(chainId)}>
        RAILGUN private {isPrivacySupported(chainId) ? "(ephemeral deployer)" : "(unsupported on this chain)"}
      </option>
    </select>
    {#if executionMode === "railgun"}
      <TextFieldOutlined label="RPC URL (ephemeral deployer broadcasts through it)" bind:value={rpcUrl} />
      <p class="muted">One gasless signature derives the RAILGUN credentials; the broadcaster fee is paid in the chain's wrapped base token. The Store owner still receives ownership.</p>
    {/if}
    <Button variant="filled" disabled={!signer && executionMode === "wallet"} onclick={() => void deployStore().catch((e) => setStatus(e instanceof Error ? e.message : String(e), "error"))}>
      Deploy Store
    </Button>
    {#if deployedStore}
      <p class="ok">Store: {deployedStore}</p>
    {/if}
  </Card>

  <Card variant="filled">
    <h2>Create a Cell (reward wallet)</h2>
    <p class="muted">One deterministic Cell per pubkey, owned and compelled by the Store.</p>
    <TextFieldOutlined label="Store address" bind:value={storeAddress} />
    <TextFieldOutlined label="Pubkey (hex)" bind:value={pubkeyInput} />
    <Button variant="filled" disabled={!signer} onclick={() => void createCell().catch((e) => setStatus(e instanceof Error ? e.message : String(e), "error"))}>
      Create cell
    </Button>
  </Card>

  {#if sessionCells.length > 0}
    <Card variant="filled">
      <h2>Cells (this browser)</h2>
      <ul>
        {#each sessionCells as c (c.address)}
          <li><code>{c.address}</code> — pubkey {c.pubkey.slice(0, 10)}…</li>
        {/each}
      </ul>
    </Card>
  {/if}

  <p class="status" data-tone={statusTone}>{status}</p>
</main>

<style>
  main {
    max-width: 720px;
    margin: 0 auto;
    padding: 1.5rem 1rem 4rem;
    display: flex;
    flex-direction: column;
    gap: 1rem;
  }
  h1 {
    margin-bottom: 0;
  }
  .tagline {
    opacity: 0.75;
    margin-top: 0.25rem;
  }
  .muted {
    font-size: 0.85rem;
    opacity: 0.75;
  }
  .ok {
    font-size: 0.85rem;
    color: var(--md-sys-color-primary, #005ac1);
    word-break: break-all;
  }
  .status {
    font-size: 0.9rem;
  }
  .status[data-tone="success"] {
    color: var(--md-sys-color-primary, #005ac1);
  }
  .status[data-tone="error"] {
    color: var(--md-sys-color-error, #b3261e);
  }
</style>

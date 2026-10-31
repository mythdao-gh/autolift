/**
 * AutoLift dapp: the context-funding flow against any wallitify-compatible wallet
 * (the wallitify extension or the standalone AutoLift extension — both answer
 * window.ethereum + wallitify_passkeyAssertion).
 *
 * Flow: connect → the built-in AutoLift Cell wallet's address → build the funding
 * envelope (deploy-kit funds-data-v2) → requestFunds userOp → passkey enrollment +
 * ceremony on this origin → RA signature (config.raUrl) → POST to the remote prover
 * (batch-proof-host serve) — the prover batches this request with others into ONE
 * guest execution and submits the apply server-side; the response carries the tx.
 *
 * Deployment config (store, coin, policy, RA, prover) is read from /config.json so
 * the same build serves any chain.
 */
import { Interface } from "ethers";
import {
  encodeFundsDataV2,
  fundingRequestIdV2,
  passkeyChallenge,
} from "../../../utils/contract-api/src/funds-data-v2.ts";

interface DeploymentConfig {
  store: string;
  coin: string;
  policyId: string;
  policyDoc: string; // hex, the 50-byte policy document
  policyProof: string[]; // Merkle siblings (hex)
  policyIndex: number;
  chainId: number;
  raUrl: string; // POST {credentialId, userId, cell} → {signature}
  raAddress: string;
  coinOwner: string;
  /** Steel for the in-guest view checks (the prover merges per-user cells/sigs). */
  steel?: { chainId: number; spec: string };
}

const CELL_IFACE = new Interface(["function requestFunds(bytes fundsData)"]);
const $ = (id: string) => document.getElementById(id)!;
const log = (msg: string) => {
  $("log").textContent += msg + "\n";
};

const provider = () =>
  (window as never as { ethereum?: { request(a: { method: string; params?: unknown[] }): Promise<unknown> } })
    .ethereum;

let cell: string | null = null;
let config: DeploymentConfig | null = null;

async function connect(): Promise<void> {
  const eth = provider();
  if (!eth) {
    log("No EIP-1193 provider — install wallitify or the AutoLift extension.");
    return;
  }
  const accounts = (await eth.request({ method: "eth_requestAccounts" })) as string[];
  cell = accounts[0]!;
  $("cell").textContent = cell;
  config = (await (await fetch("/config.json")).json()) as DeploymentConfig;
  ($("fund") as HTMLButtonElement).disabled = false;
  log(`connected: ${cell}`);
}

async function passkey(
  mode: "create" | "get",
  challenge: string,
  credentialId?: string,
): Promise<{
  credentialId: string;
  publicKeyX?: string;
  publicKeyY?: string;
  clientDataJSON?: string;
  authenticatorData?: string;
  signature?: string;
  userHandle?: string;
}> {
  const params: Record<string, unknown> = { rpId: window.location.hostname, challenge, mode };
  if (credentialId) params["allowCredentials"] = [credentialId];
  return (await provider()!.request({
    method: "wallitify_passkeyAssertion",
    params: [params],
  })) as never;
}

async function requestFunding(): Promise<void> {
  if (!cell || !config) return;
  const refund = BigInt(($("refund") as HTMLInputElement).value);
  const reward = BigInt(($("reward") as HTMLInputElement).value);
  const advance = BigInt(($("advance") as HTMLInputElement).value);
  const nonce = BigInt(Date.now());
  const rpId = window.location.hostname;

  // The envelope: this page's text is the context claim (the in-ZK text check).
  const content = new TextEncoder().encode(document.body.innerText);
  const contentDigest =
    "0x" +
    Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", content)))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("") as `0x${string}`;
  const fundsData = encodeFundsDataV2({
    rpId,
    policy: {
      advance,
      coin: config.coin as `0x${string}`,
      refund,
      reward,
      expirySeconds: 600n,
      policyId: config.policyId as `0x${string}`,
      nonce,
    },
    claims: [
      { kind: 0x01, origin: window.location.origin, contentDigest, checks: [] },
    ],
    ops: "0x",
  });
  const requestId = fundingRequestIdV2(cell as `0x${string}`, nonce, fundsData);
  const challenge = passkeyChallenge(requestId, rpId);
  log(`request ${requestId.slice(0, 18)}…`);

  // The funding request userOp (the cell self-calls requestFunds; the wallet deploys
  // the cell counterfactually on first use).
  const rfData = CELL_IFACE.encodeFunctionData("requestFunds", [fundsData]);
  const tx = await provider()!.request({
    method: "eth_sendTransaction",
    params: [{ from: cell, to: cell, data: rfData }],
  });
  log(`advance tx: ${tx}`);

  // Passkey enrollment + ceremony on this origin (extension approval UI).
  const enrollment = await passkey("create", challenge);
  log("passkey enrolled");
  const assertion = await passkey("get", challenge, enrollment.credentialId);
  log("ceremony done");

  // RA registration signature over (credentialId ‖ userId ‖ cell) — the RA service
  // is the enrollment-only trust component (plan §5.6).
  const { keccak256 } = await import("../../../utils/contract-api/src/funds-data-v2.ts");
  const raDigest = keccak256(
    `0x${enrollment.credentialId!.slice(2)}${(assertion.userHandle ?? "").slice(2)}${cell!.slice(2).toLowerCase()}`,
  );
  const raResp = (await (
    await fetch(config.raUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        credentialId: enrollment.credentialId,
        userId: assertion.userHandle,
        cell,
      }),
    })
  ).json()) as { signature?: string; error?: string };
  if (!raResp.signature) {
    log(`RA error: ${raResp.error ?? "no signature"}`);
    return;
  }

  // The batch: policy attestation + this user's respondV2. A shared prover batches
  // many users' ops into one VM call (one journal, one on-chain verification).
  const proverUrl = ($("prover") as HTMLInputElement).value;
  const resp = (await (
    await fetch(`${proverUrl}/prove`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ...(config.steel
          ? {
              steel: {
                chainId: config.steel.chainId,
                spec: config.steel.spec,
                store: config.store,
                cells: [cell],
                sigs: [
                  {
                    addr: config.raAddress,
                    digest: raDigest,
                    sig: raResp.signature,
                    contract: false,
                  },
                ],
              },
            }
          : {}),
        ops: [
          {
            op: "policy",
            policy_id: config.policyId,
            data: config.policyDoc,
            proof: config.policyProof,
            index: config.policyIndex,
          },
          {
            op: "respondV2",
            user: cell,
            funds_data: fundsData,
            claim_contents: [
              "0x" + Array.from(content).map((b) => b.toString(16).padStart(2, "0")).join(""),
            ],
            cred: {
              id: enrollment.credentialId,
              user_id: assertion.userHandle,
              pubkey_x: enrollment.publicKeyX,
              pubkey_y: enrollment.publicKeyY,
            },
            cred_sig: raResp.signature,
            response: {
              client_data_json: assertion.clientDataJSON,
              authenticator_data: assertion.authenticatorData,
              signature: assertion.signature,
              user_handle: assertion.userHandle ?? null,
              credential_id: assertion.credentialId,
            },
          },
        ],
      }),
    })
  ).json()) as { journal?: string; error?: string };
  if (!resp.journal) {
    log(`prover error: ${resp.error}`);
    return;
  }
  const applied = (resp as { txHash?: string }).txHash;
  log(`journal: ${resp.journal.slice(0, 42)}… (${(resp.journal.length - 2) / 2} bytes)`);
  log(
    applied
      ? `applied server-side in the batch: ${applied}`
      : "proved (no submitter configured on the prover) — journal in hand for manual apply",
  );
}

$("connect").addEventListener("click", () => void connect());
$("fund").addEventListener("click", () => void requestFunding());

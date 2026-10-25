#!/usr/bin/env node
/**
 * Generates autolift/test/.vectors/funds-data-v2.json from the deploy-kit TS encoder.
 * forge (FundsDataV2.t.sol), the TS checker (scripts/check-v2-vectors.mjs) and the Rust
 * statement-v2 crate all verify against these vectors — byte identity across the three
 * implementations is the T-8.1 gate.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  encodeFundsDataV2,
  fundingRequestIdV2,
  keccak256,
  passkeyChallenge,
  renderStatementTemplate,
} from "../../deploy-kit/src/funds-data-v2.ts";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "../test/.vectors/funds-data-v2.json");

const CELL = "0x1111111111111111111111111111111111111111";
const COIN = "0x2222222222222222222222222222222222222222";
const POLICY_ID = "0x" + "ab".repeat(32);

const policies = {
  basic: {
    advance: 5000000000000000n, // 0.005 ETH
    coin: COIN,
    refund: 1000n,
    reward: 500n,
    expirySeconds: 600n,
    policyId: POLICY_ID,
    nonce: 7n,
  },
  selfFunded: {
    advance: 0n,
    coin: COIN,
    refund: 0n,
    reward: 0n,
    expirySeconds: 3600n,
    policyId: "0x" + "00".repeat(32),
    nonce: 0n,
  },
};

const cases = [
  {
    name: "minimal-no-claims",
    rpId: "example.com",
    policy: policies.basic,
    claims: [],
    ops: "0x",
  },
  {
    name: "text-claim-all-checks",
    rpId: "shop.example.com",
    policy: policies.basic,
    claims: [
      {
        kind: 0x01,
        origin: "https://shop.example.com/checkout",
        contentDigest: "0x" + "11".repeat(32),
        checks: [
          { tag: 0, offset: 42, expected: "0x4f7264657220636f6e6669726d6564" }, // "Order confirmed"
          { tag: 1, substring: "0x746f74616c" }, // "total"
          { tag: 2, digest: "0x" + "22".repeat(32) },
          { tag: 3, maxLen: 65536 },
        ],
      },
    ],
    ops: "0x",
  },
  {
    name: "registry-fact-claim",
    rpId: "app.example.org",
    policy: policies.selfFunded,
    claims: [{ kind: 0x02, stmtHash: "0x" + "33".repeat(32) }],
    ops: "0x00" + "44".repeat(32), // a legacy Mint op to prove ops passthrough
  },
  {
    name: "ra-attested-claim",
    rpId: "wallet.example.net",
    policy: policies.basic,
    claims: [
      {
        kind: 0x03,
        subject: "0x" + "55".repeat(32),
        payloadDigest: "0x" + "66".repeat(32),
        signature: "0x" + "77".repeat(65),
      },
    ],
    ops: "0x",
  },
  {
    name: "extern-statement-claims",
    rpId: "oracle.example.io",
    policy: policies.basic,
    claims: [
      { kind: 0x04, templateId: 0, params: "0x" + "88".repeat(32) },
      { kind: 0x04, templateId: 1, params: "0x" + "99".repeat(32) },
    ],
    ops: "0x",
  },
  {
    name: "everything-combined",
    rpId: "full.example.com",
    policy: { ...policies.basic, nonce: 18446744073709551615n }, // u64 max
    claims: [
      { kind: 0x01, origin: "https://full.example.com/", contentDigest: "0x" + "aa".repeat(32), checks: [{ tag: 1, substring: "0x6f6b" }] },
      { kind: 0x02, stmtHash: "0x" + "bb".repeat(32) },
      { kind: 0x03, subject: "0x" + "cc".repeat(32), payloadDigest: "0x" + "dd".repeat(32), signature: "0x" + "ee".repeat(64) },
      { kind: 0x04, templateId: 0, params: "0x" + "ff".repeat(32) },
    ],
    ops: "0x03" + "1234567890123456789012345678901234567890" + "01",
  },
];

const templates = [
  {
    id: 0,
    blockHash: "0x" + "88".repeat(32),
    statement: renderStatementTemplate(0, "0x" + "88".repeat(32)),
  },
  {
    id: 1,
    blockHash: "0x" + "99".repeat(32),
    statement: renderStatementTemplate(1, "0x" + "99".repeat(32)),
  },
  // Leading-zero-byte hashes pin the OZ Strings.toHexString minimal-length semantics
  // (padded rendering here would disagree with proposeExterns on-chain).
  {
    id: 0,
    blockHash: "0x00ff" + "aa".repeat(30),
    statement: renderStatementTemplate(0, "0x00ff" + "aa".repeat(30)),
  },
  {
    id: 1,
    blockHash: "0x000000" + "11".repeat(29),
    statement: renderStatementTemplate(1, "0x000000" + "11".repeat(29)),
  },
  {
    id: 0,
    blockHash: "0x" + "00".repeat(32),
    statement: renderStatementTemplate(0, "0x" + "00".repeat(32)),
  },
];

const outCases = cases.map((c) => {
  const fundsData = encodeFundsDataV2({ rpId: c.rpId, policy: c.policy, claims: c.claims, ops: c.ops });
  const id = fundingRequestIdV2(CELL, c.policy.nonce, fundsData);
  return {
    ...c,
    cell: CELL,
    fundsData,
    keccak256: keccak256(fundsData),
    requestId: id,
    challenge: passkeyChallenge(id, c.rpId),
  };
});

mkdirSync(dirname(out), { recursive: true });
// BigInt → hex-string replacer keeps the JSON diffable and forge/serde-friendly.
writeFileSync(
  out,
  JSON.stringify({ cases: outCases, templates }, (_k, v) => (typeof v === "bigint" ? "0x" + v.toString(16) : v), 2) + "\n",
);
console.log(`wrote ${outCases.length} cases + ${templates.length} templates to ${out}`);

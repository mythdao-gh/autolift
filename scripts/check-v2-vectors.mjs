#!/usr/bin/env node
/**
 * Cross-checks autolift/test/.vectors/funds-data-v2.json against the deploy-kit TS
 * encoder: regenerates every case from the structured fields (encoder must reproduce
 * the stored bytes), decodes the stored bytes (decoder must reproduce the fields),
 * and re-derives id/challenge/templates. Run: node scripts/check-v2-vectors.mjs
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import {
  decodeFundsDataV2,
  encodeFundsDataV2,
  fundingRequestIdV2,
  keccak256,
  passkeyChallenge,
  renderStatementTemplate,
} from "../../deploy-kit/src/funds-data-v2.ts";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(here, "../test/.vectors/funds-data-v2.json"), "utf8"));

const toBig = (v) => (typeof v === "string" && v.startsWith("0x") ? BigInt(v) : BigInt(v));
const revivePolicy = (p) => ({
  advance: toBig(p.advance),
  coin: p.coin,
  refund: toBig(p.refund),
  reward: toBig(p.reward),
  expirySeconds: toBig(p.expirySeconds),
  policyId: p.policyId,
  nonce: toBig(p.nonce),
});

let checked = 0;
for (const c of vectors.cases) {
  const structured = { rpId: c.rpId, policy: revivePolicy(c.policy), claims: c.claims, ops: c.ops };
  const encoded = encodeFundsDataV2(structured);
  assert.equal(encoded, c.fundsData, `${c.name}: encode mismatch`);
  assert.equal(keccak256(c.fundsData), c.keccak256, `${c.name}: keccak mismatch`);

  const decoded = decodeFundsDataV2(c.fundsData);
  assert.equal(decoded.rpId, c.rpId, `${c.name}: rpId`);
  const p = revivePolicy(c.policy);
  assert.deepEqual(
    { ...decoded.policy },
    { advance: p.advance, coin: p.coin.toLowerCase(), refund: p.refund, reward: p.reward, expirySeconds: p.expirySeconds, policyId: p.policyId, nonce: p.nonce },
    `${c.name}: policy round-trip`,
  );
  assert.equal(decoded.claims.length, c.claims.length, `${c.name}: claims length`);
  assert.deepEqual(decoded.claims, c.claims, `${c.name}: claims round-trip`);
  assert.equal(decoded.ops, c.ops, `${c.name}: ops`);

  const id = fundingRequestIdV2(c.cell, p.nonce, c.fundsData);
  assert.equal(id, c.requestId, `${c.name}: request id`);
  assert.equal(passkeyChallenge(id, c.rpId), c.challenge, `${c.name}: challenge`);
  checked++;
}

for (const t of vectors.templates) {
  assert.equal(renderStatementTemplate(t.id, t.blockHash), t.statement, `template ${t.id}`);
  checked++;
}

console.log(`check-v2-vectors: ${checked} entries verified (${vectors.cases.length} cases, ${vectors.templates.length} templates)`);

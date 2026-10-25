//! AutoLift funding-statement v2 ("ALT2") — canonical encoding.
//!
//! Spec: ../../CONTEXT-FUNDING-PLAN.md §3.2 / Appendix A. Byte identity with
//! deploy-kit/src/funds-data-v2.ts (TS) and src/FundsDataV2.sol (Solidity) is enforced
//! by the golden vectors in test/.vectors/funds-data-v2.json (see `tests` below).

use sha3::{Digest, Keccak256};

pub const MAGIC: &[u8; 4] = b"ALT2";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub advance: u128,
    pub coin: [u8; 20],
    pub refund: u128,
    pub reward: u128,
    pub expiry_seconds: u64,
    pub policy_id: [u8; 32],
    pub nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextCheck {
    Equals { offset: u32, expected: Vec<u8> },
    Contains(Vec<u8>),
    Sha256Eq([u8; 32]),
    MaxLen(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    TextContent {
        origin: String,
        content_digest: [u8; 32],
        checks: Vec<TextCheck>,
    },
    RegistryFact([u8; 32]),
    RaAttested {
        subject: [u8; 32],
        payload_digest: [u8; 32],
        signature: Vec<u8>,
    },
    ExternStatement { template_id: u16, params: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundsDataV2 {
    pub rp_id: String,
    pub policy: Policy,
    pub claims: Vec<Claim>,
    pub ops: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Encode
// ---------------------------------------------------------------------------

fn u16be(v: &mut Vec<u8>, n: u16) {
    v.extend(n.to_be_bytes());
}
fn u32be(v: &mut Vec<u8>, n: u32) {
    v.extend(n.to_be_bytes());
}
fn u64be(v: &mut Vec<u8>, n: u64) {
    v.extend(n.to_be_bytes());
}
fn u128be(v: &mut Vec<u8>, n: u128) {
    v.extend(n.to_be_bytes());
}

pub fn encode_text_check(check: &TextCheck, v: &mut Vec<u8>) {
    match check {
        TextCheck::Equals { offset, expected } => {
            v.push(0);
            u32be(v, 4 + expected.len() as u32);
            u32be(v, *offset);
            v.extend(expected.iter().cloned());
        }
        TextCheck::Contains(substring) => {
            v.push(1);
            u32be(v, substring.len() as u32);
            v.extend(substring.iter().cloned());
        }
        TextCheck::Sha256Eq(digest) => {
            v.push(2);
            u32be(v, 32);
            v.extend(*digest);
        }
        TextCheck::MaxLen(n) => {
            v.push(3);
            u32be(v, 4);
            u32be(v, *n);
        }
    }
}

pub fn encode_claim(claim: &Claim, v: &mut Vec<u8>) {
    let mut body = Vec::new();
    let kind: u8 = match claim {
        Claim::TextContent {
            origin,
            content_digest,
            checks,
        } => {
            u16be(&mut body, origin.len() as u16);
            body.extend(origin.as_bytes());
            body.extend(*content_digest);
            u16be(&mut body, checks.len() as u16);
            for c in checks {
                encode_text_check(c, &mut body);
            }
            0x01
        }
        Claim::RegistryFact(stmt_hash) => {
            body.extend(*stmt_hash);
            0x02
        }
        Claim::RaAttested {
            subject,
            payload_digest,
            signature,
        } => {
            body.extend(*subject);
            body.extend(*payload_digest);
            body.extend(signature.iter().cloned());
            0x03
        }
        Claim::ExternStatement {
            template_id,
            params,
        } => {
            u16be(&mut body, *template_id);
            body.extend(params.iter().cloned());
            0x04
        }
    };
    v.push(kind);
    u32be(v, body.len() as u32);
    v.extend(body);
}

pub fn encode(input: &FundsDataV2) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(MAGIC);
    u16be(&mut v, input.rp_id.len() as u16);
    v.extend(input.rp_id.as_bytes());
    v.push(0xff);
    u128be(&mut v, input.policy.advance);
    v.extend(input.policy.coin);
    u128be(&mut v, input.policy.refund);
    u128be(&mut v, input.policy.reward);
    u64be(&mut v, input.policy.expiry_seconds);
    v.extend(input.policy.policy_id);
    u64be(&mut v, input.policy.nonce);
    u16be(&mut v, input.claims.len() as u16);
    for c in &input.claims {
        encode_claim(c, &mut v);
    }
    v.extend(input.ops.iter().cloned());
    v
}

// ---------------------------------------------------------------------------
// Statement templates (optimistic statement registry — plan §3.4.2)
// Only genuinely non-programmable facts get templates.
// ---------------------------------------------------------------------------

pub const TEMPLATE_LITECOIN_BLOCK_HASH: u16 = 0;
pub const TEMPLATE_BITCOIN_BLOCK_HASH: u16 = 1;

pub fn render_statement_template(template_id: u16, block_hash: &[u8; 32]) -> String {
    // OZ Strings.toHexString(uint256) semantics: minimal-length (leading zero BYTES
    // dropped, first nonzero byte keeps both nibbles; all-zero renders "00"). Byte
    // identity with proposeExterns' on-chain rendering is load-bearing — a leading-zero
    // block hash must land on the same statement string. (The legacy guest's plain
    // hex::encode pads to 64 and disagrees on ~1/256 of blocks; T-8.6 routes it here.)
    let first = block_hash.iter().position(|b| *b != 0);
    let hex = match first {
        Some(i) => hex::encode(&block_hash[i..]),
        None => "00".to_string(),
    };
    match template_id {
        TEMPLATE_LITECOIN_BLOCK_HASH => {
            format!("The following is a valid Litecoin block hash:0x{hex}")
        }
        TEMPLATE_BITCOIN_BLOCK_HASH => {
            format!("The following is a valid Bitcoin block hash:0x{hex}")
        }
        _ => panic!("unknown statement template {template_id}"),
    }
}

// ---------------------------------------------------------------------------
// Id / challenge derivation (must match deploy-kit byte-for-byte)
// ---------------------------------------------------------------------------

pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Guest-visible request id for v2 envelopes: keccak256(cell ‖ nonce be64 ‖ fundsData).
pub fn funding_request_id(cell: &[u8; 20], nonce: u64, funds_data: &[u8]) -> [u8; 32] {
    keccak256(&[cell, &nonce.to_be_bytes(), funds_data])
}

/// Passkey ceremony challenge: keccak256(id ‖ rpId as utf8).
pub fn passkey_challenge(id: &[u8; 32], rp_id: &str) -> [u8; 32] {
    keccak256(&[id, rp_id.as_bytes()])
}

// ---------------------------------------------------------------------------
// Golden vectors
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    const VECTORS: &str = include_str!("../../../test/.vectors/funds-data-v2.json");

    #[derive(Deserialize)]
    struct Vectors {
        cases: Vec<VectorCase>,
        templates: Vec<VectorTemplate>,
    }
    #[derive(Deserialize)]
    struct VectorPolicy {
        advance: String,
        coin: String,
        refund: String,
        reward: String,
        #[serde(rename = "expirySeconds")]
        expiry_seconds: String,
        #[serde(rename = "policyId")]
        policy_id: String,
        nonce: String,
    }
    #[derive(Deserialize)]
    struct VectorCase {
        name: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        policy: VectorPolicy,
        claims: Vec<serde_json::Value>,
        ops: String,
        cell: String,
        #[serde(rename = "fundsData")]
        funds_data: String,
        keccak256: String,
        #[serde(rename = "requestId")]
        request_id: String,
        challenge: String,
    }
    #[derive(Deserialize)]
    struct VectorTemplate {
        id: u16,
        #[serde(rename = "blockHash")]
        block_hash: String,
        statement: String,
    }

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s.strip_prefix("0x").unwrap()).unwrap()
    }
    fn hexnum(s: &str) -> u128 {
        u128::from_str_radix(s.strip_prefix("0x").unwrap(), 16).unwrap()
    }

    fn revive_claim(c: &serde_json::Value) -> Claim {
        let kind = c["kind"].as_u64().unwrap() as u8;
        match kind {
            0x01 => Claim::TextContent {
                origin: c["origin"].as_str().unwrap().to_string(),
                content_digest: unhex(c["contentDigest"].as_str().unwrap()).try_into().unwrap(),
                checks: c["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|ch| {
                        let tag = ch["tag"].as_u64().unwrap() as u8;
                        match tag {
                            0 => TextCheck::Equals {
                                offset: ch["offset"].as_u64().unwrap() as u32,
                                expected: unhex(ch["expected"].as_str().unwrap()),
                            },
                            1 => TextCheck::Contains(unhex(ch["substring"].as_str().unwrap())),
                            2 => TextCheck::Sha256Eq(
                                unhex(ch["digest"].as_str().unwrap()).try_into().unwrap(),
                            ),
                            3 => TextCheck::MaxLen(ch["maxLen"].as_u64().unwrap() as u32),
                            _ => panic!("unknown check tag"),
                        }
                    })
                    .collect(),
            },
            0x02 => Claim::RegistryFact(unhex(c["stmtHash"].as_str().unwrap()).try_into().unwrap()),
            0x03 => Claim::RaAttested {
                subject: unhex(c["subject"].as_str().unwrap()).try_into().unwrap(),
                payload_digest: unhex(c["payloadDigest"].as_str().unwrap()).try_into().unwrap(),
                signature: unhex(c["signature"].as_str().unwrap()),
            },
            0x04 => Claim::ExternStatement {
                template_id: c["templateId"].as_u64().unwrap() as u16,
                params: unhex(c["params"].as_str().unwrap()),
            },
            _ => panic!("unknown claim kind"),
        }
    }

    #[test]
    fn golden_vectors_match() {
        let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(vectors.cases.len(), 6);
        for case in &vectors.cases {
            let input = FundsDataV2 {
                rp_id: case.rp_id.clone(),
                policy: Policy {
                    advance: hexnum(&case.policy.advance),
                    coin: unhex(&case.policy.coin).try_into().unwrap(),
                    refund: hexnum(&case.policy.refund),
                    reward: hexnum(&case.policy.reward),
                    expiry_seconds: hexnum(&case.policy.expiry_seconds) as u64,
                    policy_id: unhex(&case.policy.policy_id).try_into().unwrap(),
                    nonce: hexnum(&case.policy.nonce) as u64,
                },
                claims: case.claims.iter().map(revive_claim).collect(),
                ops: unhex(&case.ops),
            };
            let encoded = encode(&input);
            assert_eq!(hex::encode(&encoded), unhex(&case.funds_data).iter().map(|b| format!("{b:02x}")).collect::<String>(), "{}", case.name);
            let id = funding_request_id(
                &unhex(&case.cell).try_into().unwrap(),
                input.policy.nonce,
                &encoded,
            );
            assert_eq!(hex::encode(id), case.request_id.strip_prefix("0x").unwrap(), "{} id", case.name);
            assert_eq!(
                hex::encode(passkey_challenge(&id, &case.rp_id)),
                case.challenge.strip_prefix("0x").unwrap(),
                "{} challenge",
                case.name
            );
        }
        for t in &vectors.templates {
            let got = render_statement_template(t.id, &unhex(&t.block_hash).try_into().unwrap());
            assert_eq!(got, t.statement, "template {}", t.id);
        }
    }
}

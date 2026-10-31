//! AutoLift funding-statement v2 ("ALT2") — canonical encoding.
//!
//! Spec: ../../CONTEXT-FUNDING-PLAN.md §3.2 / Appendix A. Byte identity with
//! deploy-kit/src/funds-data-v2.ts (TS) and src/FundsDataV2.sol (Solidity) is enforced
//! by the golden vectors in test/.vectors/funds-data-v2.json (see `tests` below).

use sha2::Sha256;
use sha3::{Digest, Keccak256};

pub mod batchops;

pub const MAGIC: &[u8; 4] = b"ALT2";

/// Proof-IO types shared by the guest and the host runner (single serde definition —
/// risc0's env read/write codec makes the wire format order-sensitive).
pub mod io {
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, Clone, Debug)]
    pub struct PasskeyCredential {
        pub id: Vec<u8>,
        pub user_id: Vec<u8>,
        pub pubkey_x: [u8; 32],
        pub pubkey_y: [u8; 32],
    }

    #[derive(Serialize, Deserialize, Clone, Debug)]
    pub struct PasskeyAssertion {
        pub client_data_json: Vec<u8>,
        pub authenticator_data: Vec<u8>,
        /// ASN.1 DER ECDSA signature, as authenticators return it.
        pub signature: Vec<u8>,
        pub user_handle: Option<Vec<u8>>,
        pub credential_id: Vec<u8>,
    }

    /// A CheckSig the guest must verify in Steel mode: EOA sigs verify by ecrecover
    /// in-guest; contract signers by a Steel `isValidSignature` view call at the
    /// committed block.
    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct SteelSigDecl {
        pub addr: [u8; 20],
        pub digest: [u8; 32],
        pub sig: Vec<u8>,
        /// true = ERC-1271 contract signer (Steel view call); false = EOA (ecrecover).
        pub contract: bool,
    }

    /// Steel migration (plan §3.6/OQ-13) declarations. When this op is present the
    /// guest reads a trailing `EthEvmInput` (a separate env read after the op stream),
    /// verifies every view check it committed (CheckSig / CheckUserPubKey) against the
    /// committed block, and appends the 96-byte Steel commitment to the journal. The
    /// declared cells/sigs must equal the accumulated checks exactly (set equality) —
    /// a host cannot smuggle an unchecked op past the guest.
    #[derive(Serialize, Deserialize, Clone, Debug)]
    pub struct SteelViews {
        pub chain_id: u64,
        /// revm SpecId selector: 0 = CANCUN, 1 = PRAGUE.
        pub spec_id: u8,
        pub store: [u8; 20],
        pub cells: Vec<[u8; 20]>,
        pub sigs: Vec<SteelSigDecl>,
    }

    #[derive(Serialize, Deserialize)]
    pub enum InputOp {
        SigHash {
            user: [u8; 20],
            data: Vec<u8>,
            pubkey_sig: Vec<u8>,
        },
        Respond {
            user: [u8; 20],
            ctr: u64,
            funds_data: Vec<u8>,
            claim_data: Vec<u8>,
            cred: PasskeyCredential,
            cred_sig: Vec<u8>,
            response: PasskeyAssertion,
        },
        /// v2 (ALT2 envelope, plan §3.2): nonce lives in the envelope; claim contents
        /// for kind-0x01 text claims ride along in claim order (digest-verified).
        RespondV2 {
            user: [u8; 20],
            funds_data: Vec<u8>,
            claim_contents: Vec<Vec<u8>>,
            cred: PasskeyCredential,
            cred_sig: Vec<u8>,
            response: PasskeyAssertion,
        },
        /// Steel view-check declarations (plan §3.6). The Steel env input follows the
        /// op stream as a separate typed read.
        SteelViews(SteelViews),
        /// Policy attestation (policy-in-data): the policy document + Merkle proof
        /// against the registered root. Must be the FIRST op — the guest commits the
        /// root as the journal's 32-byte prefix before any actions.
        PolicyAttestation {
            policy_id: [u8; 32],
            data: Vec<u8>,
            proof: Vec<[u8; 32]>,
            index: u64,
        },
    }
}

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
// Decode (the guest parses the envelope; the Store parses it in Solidity)
// ---------------------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { bytes: data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.pos + n > self.bytes.len() {
            return Err("fundsData v2: truncated");
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, &'static str> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn u128(&mut self) -> Result<u128, &'static str> {
        Ok(u128::from_be_bytes(self.take(16)?.try_into().unwrap()))
    }
}

pub fn is_v2(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == MAGIC
}

pub fn decode(data: &[u8]) -> Result<FundsDataV2, &'static str> {
    if !is_v2(data) {
        return Err("fundsData: not an ALT2 envelope");
    }
    let mut r = Reader::new(data);
    r.take(4)?;
    let rp_id_len = r.u16()? as usize;
    let rp_id = String::from_utf8(r.take(rp_id_len)?.to_vec()).map_err(|_| "bad rpId utf8")?;
    if r.u8()? != 0xff {
        return Err("fundsData v2: missing separator");
    }
    let policy = Policy {
        advance: r.u128()?,
        coin: r.take(20)?.try_into().unwrap(),
        refund: r.u128()?,
        reward: r.u128()?,
        expiry_seconds: r.u64()?,
        policy_id: r.take(32)?.try_into().unwrap(),
        nonce: r.u64()?,
    };
    let claims_count = r.u16()?;
    let mut claims = Vec::new();
    for _ in 0..claims_count {
        let kind = r.u8()?;
        let len = r.u32()? as usize;
        let body = r.take(len)?;
        let mut b = Reader::new(body);
        let claim = match kind {
            0x01 => {
                let origin_len = b.u16()? as usize;
                let origin = String::from_utf8(b.take(origin_len)?.to_vec()).map_err(|_| "bad origin utf8")?;
                let content_digest: [u8; 32] = b.take(32)?.try_into().unwrap();
                let check_count = b.u16()?;
                let mut checks = Vec::new();
                for _ in 0..check_count {
                    let tag = b.u8()?;
                    let clen = b.u32()? as usize;
                    let cbody = b.take(clen)?;
                    let check = match tag {
                        0 => TextCheck::Equals {
                            offset: u32::from_be_bytes(cbody[0..4].try_into().unwrap()),
                            expected: cbody[4..].to_vec(),
                        },
                        1 => TextCheck::Contains(cbody.to_vec()),
                        2 => TextCheck::Sha256Eq(cbody.try_into().map_err(|_| "bad digest")?),
                        3 => TextCheck::MaxLen(u32::from_be_bytes(cbody.try_into().map_err(|_| "bad maxLen")?)),
                        _ => return Err("unknown text check tag"),
                    };
                    checks.push(check);
                }
                Claim::TextContent { origin, content_digest, checks }
            }
            0x02 => Claim::RegistryFact(body.try_into().map_err(|_| "bad stmtHash")?),
            0x03 => Claim::RaAttested {
                subject: b.take(32)?.try_into().unwrap(),
                payload_digest: b.take(32)?.try_into().unwrap(),
                signature: b.take(b.bytes.len() - b.pos)?.to_vec(),
            },
            0x04 => {
                let template_id = b.u16()?;
                let params = b.take(b.bytes.len() - b.pos)?.to_vec();
                Claim::ExternStatement { template_id, params }
            }
            _ => return Err("unknown claim kind"),
        };
        claims.push(claim);
    }
    let ops = r.take(r.bytes.len() - r.pos)?.to_vec();
    Ok(FundsDataV2 { rp_id, policy, claims, ops })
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

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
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
// Claim evaluation (guest-side; pure functions, host-testable)
// ---------------------------------------------------------------------------

/// origin ⊆ rpId's registrable domain: host equal, or a subdomain. The passkey
/// ceremony's rpId pins the origin class; the text claim's origin must live inside it.
pub fn origin_matches_rp_id(origin: &str, rp_id: &str) -> bool {
    let host = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin)
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    host == rp_id || host.ends_with(&format!(".{rp_id}"))
}

/// Evaluate the v1 text check set against content bytes.
pub fn eval_text_checks(content: &[u8], checks: &[TextCheck]) -> bool {
    checks.iter().all(|c| match c {
        TextCheck::Equals { offset, expected } => {
            let o = *offset as usize;
            content.len() >= o + expected.len() && &content[o..o + expected.len()] == expected.as_slice()
        }
        TextCheck::Contains(needle) => {
            !needle.is_empty()
                && content
                    .windows(needle.len())
                    .any(|w| w == needle.as_slice())
        }
        TextCheck::Sha256Eq(digest) => {
            let mut h = Sha256::new();
            h.update(content);
            let out: [u8; 32] = h.finalize().into();
            &out == digest
        }
        TextCheck::MaxLen(n) => content.len() <= *n as usize,
    })
}

// ---------------------------------------------------------------------------
// Policy documents (policy-in-data, plan §2.4 revision: ONE image per version)
// ---------------------------------------------------------------------------

/// A policy document: 50 bytes, big-endian. The policy is guest INPUT DATA — it is
/// Merkle-proven against a root registered on-chain per policyId, so one guest image
/// serves every policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDoc {
    pub max_advance: u128,
    pub max_refund: u128,
    pub max_reward: u128,
    /// Minimum number of claims that must fully verify.
    pub min_claims: u8,
    /// Claim kinds that MUST be present: bit (1 << (kind-1)) per ALT2 claim kind.
    pub require_kinds_mask: u8,
}

pub fn decode_policy(data: &[u8]) -> Result<PolicyDoc, &'static str> {
    if data.len() != 50 {
        return Err("policy doc 50-byte layout");
    }
    Ok(PolicyDoc {
        max_advance: u128::from_be_bytes(data[0..16].try_into().unwrap()),
        max_refund: u128::from_be_bytes(data[16..32].try_into().unwrap()),
        max_reward: u128::from_be_bytes(data[32..48].try_into().unwrap()),
        min_claims: data[48],
        require_kinds_mask: data[49],
    })
}

/// Bit in PolicyDoc.require_kinds_mask for an ALT2 claim kind (1..=4).
pub fn claim_kind_bit(kind: u8) -> u8 {
    assert!((1..=4).contains(&kind), "unknown claim kind");
    1 << (kind - 1)
}

/// Merkle leaf for a policy: keccak256(policyId ‖ policyData).
pub fn policy_leaf(policy_id: &[u8; 32], data: &[u8]) -> [u8; 32] {
    keccak256(&[policy_id, data])
}

/// Fold a leaf to the root: index bit i (LSB-first) says whether the node is the
/// right child at level i. No domain separation (documented; the leaves are
/// fixed-width hashes so second-preimage ambiguity does not apply).
pub fn merkle_root(leaf: [u8; 32], proof: &[[u8; 32]], index: u64) -> [u8; 32] {
    let mut node = leaf;
    for (level, sibling) in proof.iter().enumerate() {
        node = if (index >> level) & 1 == 1 {
            keccak256(&[sibling, &node])
        } else {
            keccak256(&[&node, sibling])
        };
    }
    node
}

/// Enforce a policy document against the proven claims and the envelope's declared
/// amounts. `claims_valid` counts fully-verified claims; `kinds_present` is the mask
/// of claim kinds that verified.
pub fn enforce_policy(
    doc: &PolicyDoc,
    policy: &Policy,
    claims_valid: usize,
    kinds_present: u8,
) -> Result<(), &'static str> {
    if policy.advance > doc.max_advance {
        return Err("policy: advance over cap");
    }
    if policy.refund > doc.max_refund {
        return Err("policy: refund over cap");
    }
    if policy.reward > doc.max_reward {
        return Err("policy: reward over cap");
    }
    if claims_valid < doc.min_claims as usize {
        return Err("policy: not enough claims");
    }
    if kinds_present & doc.require_kinds_mask != doc.require_kinds_mask {
        return Err("policy: required claim kinds missing");
    }
    Ok(())
}

/// Policy-zero (the default imageId's policy): the envelope's declared amounts are
/// allowed iff at least one claim was fully proven (context present). Richer policies
/// (e.g. payout = f(extern statement terms)) register as new policyIds (plan §2.4).
pub fn policy_zero_amounts(claims_valid: usize, policy: &Policy) -> Option<(u128, u128)> {
    if claims_valid == 0 {
        return None;
    }
    Some((policy.refund, policy.reward))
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

    #[test]
    fn origin_matching() {
        assert!(origin_matches_rp_id("https://example.com/x", "example.com"));
        assert!(origin_matches_rp_id("example.com", "example.com"));
        assert!(origin_matches_rp_id("https://shop.example.com/checkout", "example.com"));
        assert!(!origin_matches_rp_id("https://example.com.evil.com", "example.com"));
        assert!(!origin_matches_rp_id("https://other.com", "example.com"));
    }

    #[test]
    fn text_checks_eval() {
        let content = b"order 123 confirmed; total 42.00";
        assert!(eval_text_checks(content, &[TextCheck::Contains(b"total".to_vec())]));
        assert!(!eval_text_checks(content, &[TextCheck::Contains(b"missing".to_vec())]));
        assert!(eval_text_checks(
            content,
            &[TextCheck::Equals { offset: 6, expected: b"123".to_vec() }]
        ));
        assert!(!eval_text_checks(
            content,
            &[TextCheck::Equals { offset: 6, expected: b"124".to_vec() }]
        ));
        assert!(eval_text_checks(content, &[TextCheck::MaxLen(64)]));
        assert!(!eval_text_checks(content, &[TextCheck::MaxLen(4)]));
        let mut h = Sha256::new();
        h.update(content);
        let digest: [u8; 32] = h.finalize().into();
        assert!(eval_text_checks(content, &[TextCheck::Sha256Eq(digest)]));
        assert!(policy_zero_amounts(1, &Policy {
            advance: 1, coin: [0; 20], refund: 7, reward: 3, expiry_seconds: 0,
            policy_id: [0; 32], nonce: 0,
        }) == Some((7, 3)));
        assert!(policy_zero_amounts(0, &Policy {
            advance: 1, coin: [0; 20], refund: 7, reward: 3, expiry_seconds: 0,
            policy_id: [0; 32], nonce: 0,
        }).is_none());
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    fn doc_bytes(max_advance: u128, max_refund: u128, max_reward: u128, min_claims: u8, kinds: u8) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(max_advance.to_be_bytes());
        v.extend(max_refund.to_be_bytes());
        v.extend(max_reward.to_be_bytes());
        v.push(min_claims);
        v.push(kinds);
        v
    }

    #[test]
    fn policy_doc_roundtrip_and_enforcement() {
        let data = doc_bytes(10, 20, 30, 1, 0b1001); // text + extern required
        let doc = decode_policy(&data).unwrap();
        assert_eq!(doc.max_advance, 10);
        assert_eq!(doc.max_refund, 20);
        assert_eq!(doc.max_reward, 30);
        assert_eq!(doc.min_claims, 1);
        assert_eq!(doc.require_kinds_mask, 0b1001);
        assert!(decode_policy(&data[..49]).is_err());

        let policy = Policy {
            advance: 10, coin: [0; 20], refund: 20, reward: 5,
            expiry_seconds: 600, policy_id: [0x42; 32], nonce: 1,
        };
        // caps pass; kinds mask needs text+extern
        assert!(enforce_policy(&doc, &policy, 2, 0b1001).is_ok());
        assert!(enforce_policy(&doc, &policy, 2, 0b0001).is_err()); // extern missing
        assert!(enforce_policy(&doc, &policy, 0, 0b1001).is_err()); // min claims
        let over = Policy { advance: 11, ..policy };
        assert!(enforce_policy(&doc, &over, 2, 0b1001).is_err());
    }

    #[test]
    fn merkle_root_matches_index_fold() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        // single leaf
        assert_eq!(merkle_root(a, &[], 0), a);
        // two leaves: root = keccak(a‖b); proof for a = [b], index 0; for b = [a], index 1
        let root = keccak256(&[&a, &b]);
        assert_eq!(merkle_root(a, &[b], 0), root);
        assert_eq!(merkle_root(b, &[a], 1), root);
        // four leaves (perfect tree): leaves a,b,c,d
        let c = [3u8; 32];
        let d = [4u8; 32];
        let ab = keccak256(&[&a, &b]);
        let cd = keccak256(&[&c, &d]);
        let root4 = keccak256(&[&ab, &cd]);
        assert_eq!(merkle_root(c, &[d, ab], 2), root4);
        assert_eq!(merkle_root(b, &[a, cd], 1), root4);
    }

    #[test]
    fn policy_leaf_binds_id_and_data() {
        let id = [0x42; 32];
        let data = doc_bytes(1, 2, 3, 1, 0);
        let leaf = policy_leaf(&id, &data);
        assert_eq!(leaf, keccak256(&[&id, &data]));
        assert_ne!(leaf, policy_leaf(&[0x43; 32], &data));
    }
}

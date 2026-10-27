use std::{
    array,
    collections::BTreeSet,
    io::{Cursor, Read},
};

use risc0_zkvm::guest::env;
use serde::{Deserialize, Serialize};
use sha3::Digest;
use slh_dsa::signature::Verifier;

mod steel;
mod webauthn;
use statement_v2::io::{InputOp, PasskeyAssertion, PasskeyCredential, SteelViews};

risc0_zkvm::guest::entry!(main);
enum CompelledResultOp {
    Noop,
    RequireHash([u8; 32]),
}
enum Op {
    Mint([u8; 32]),
    Request {
        id: [u8; 32],
        funds_data_hash: [u8; 32],
        op: UserOp,
    },
    CheckSig {
        addr: [u8; 20],
        hash: [u8; 32],
        sig: Vec<u8>,
    },
    User {
        id: [u8; 20],
        op: UserOp,
    },
}
enum UserOp {
    Send {
        coin: [u8; 20],
        amount: [u8; 32],
    },
    Compel {
        target: [u8; 20],
        data: Vec<u8>,
        result: CompelledResultOp,
    },
    CheckUserPubKey {
        key: [u8; 32],
    },
    VerifyStmt([u8; 32]),
    /// Funding settlement (on-chain request sub-op 0x4): refund+reward in the policy's
    /// coin, paid from the Store's holdings (plan §4.3).
    Settle {
        coin: [u8; 20],
        refund: u128,
        reward: u128,
    },
}
impl CompelledResultOp {
    fn bytes(&self, v: &mut Vec<u8>) {
        match self {
            CompelledResultOp::Noop => {
                v.push(0);
            }
            CompelledResultOp::RequireHash(h) => {
                v.push(1);
                v.extend(*h);
            }
        }
    }
}
impl UserOp {
    fn bytes(&self, v: &mut Vec<u8>) {
        match self {
            UserOp::Send { coin, amount } => {
                v.push(0);
                v.extend(*coin);
                v.extend(*amount);
            }
            UserOp::Compel {
                target,
                data,
                result,
            } => {
                v.push(1);
                v.extend(*target);
                v.extend((data.len() as u32).to_be_bytes());
                v.extend(data.iter().cloned());
                result.bytes(v);
            }
            UserOp::CheckUserPubKey { key } => {
                v.push(2);
                v.extend(*key);
            }
            UserOp::VerifyStmt(a) => {
                v.push(3);
                v.extend(*a);
            }
            UserOp::Settle {
                coin,
                refund,
                reward,
            } => {
                v.push(4);
                v.extend(*coin);
                v.extend(refund.to_be_bytes());
                v.extend(reward.to_be_bytes());
            }
        }
    }
}
impl Op {
    fn bytes(&self, v: &mut Vec<u8>) {
        match self {
            Op::Mint(a) => {
                v.push(0);
                v.extend(*a);
            }
            Op::Request {
                id,
                funds_data_hash,
                op,
            } => {
                v.push(1);
                v.extend(*id);
                v.extend(*funds_data_hash);
                op.bytes(v);
            }
            Op::CheckSig { addr, hash, sig } => {
                v.push(2);
                v.extend(*addr);
                v.extend(*hash);
                v.extend((sig.len() as u32).to_be_bytes());
                v.extend(sig.iter().cloned());
            }
            Op::User { id, op } => {
                v.push(3);
                v.extend(*id);
                op.bytes(v);
            }
        }
    }
}

/// Dev RA identity: Anvil account #9. Production RA rotation = new policy image
/// (plan §5.6); the address is source-committed so the guest builds reproducibly
/// (fixes the missing ra.bin build break, plan §7.1).
const RA: [u8; 20] = hex_literal::hex!("a0Ee7A142d267C1f36714E4a8F75612F20a79720");

const CB_LTC: [u8; 20] = hex_literal::hex!("cb17C9Db87B595717C857a08468793f5bAb6445F");

fn main() {
    let mut commit_buf: Vec<u8> = Vec::new();
    // Steel migration (OQ-13): view checks are accumulated as they are committed;
    // when a SteelViews op arrives, steel::run verifies them all in-guest and appends
    // the commitment. Without the op they fall through to on-chain verification.
    let mut pending_sigs: Vec<([u8; 20], [u8; 32], Vec<u8>)> = Vec::new();
    let mut pending_cells: Vec<([u8; 20], [u8; 32])> = Vec::new();
    let mut steel_decl: Option<SteelViews> = None;
    // Policy-in-data (plan §2.4 revision): the policy document arrives as input data,
    // Merkle-proven to a root registered on-chain; the root is committed as the
    // journal's 32-byte prefix (before any actions) so one image serves all policies.
    // Policy-in-data becomes BATCHED policies: attestations (front of the input) each
    // bind a policyId to a Merkle-proven root; the journal carries them as a header
    // ("ALB1" ‖ u16be count ‖ (policyId ‖ root)*) before the actions, so one proof —
    // and one on-chain verification — settles many users' requests in one call.
    let mut attested: Vec<([u8; 32], [u8; 32], statement_v2::PolicyDoc)> = Vec::new();
    // VerifyStmt dedup across the whole action stream (canonical OOV3 settles are not
    // idempotent at the statement level; plan §3.4.4).
    let mut seen_stmts: BTreeSet<[u8; 32]> = BTreeSet::new();
    macro_rules! commit_op {
        ($a:expr) => {
            match $a {
                a => {
                    Op::bytes(&a, &mut commit_buf);
                    env::commit_slice(&commit_buf);
                    commit_buf.clear();
                }
            }
        };
    }
    let op_count: u32 = env::read();
    let mut ops: Vec<InputOp> = Vec::with_capacity(op_count as usize);
    for _ in 0..op_count {
        ops.push(env::read::<InputOp>());
    }
    // Header pass: collect the policy attestations (they must precede every
    // action-committing op), then commit the batch header before any actions.
    let has_v2 = ops
        .iter()
        .any(|op| matches!(op, InputOp::RespondV2 { .. } | InputOp::PolicyAttestation { .. }));
    if has_v2 {
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (i, op) in ops.iter().enumerate() {
            if let InputOp::PolicyAttestation {
                policy_id,
                data,
                proof,
                index,
            } = op
            {
                let leaf = statement_v2::policy_leaf(policy_id, data);
                let root = statement_v2::merkle_root(leaf, proof, *index);
                let doc = statement_v2::decode_policy(data).expect("bad policy doc");
                if seen.insert(*policy_id) {
                    attested.push((*policy_id, root, doc));
                }
            } else if matches!(
                op,
                InputOp::Respond { .. } | InputOp::RespondV2 { .. } | InputOp::SigHash { .. }
            ) && !matches!(op, InputOp::SteelViews(_))
            {
                // First action-committing op: attestations must not appear after it.
                for later in ops.iter().skip(i + 1) {
                    assert!(
                        !matches!(later, InputOp::PolicyAttestation { .. }),
                        "policy attestation must precede all action ops"
                    );
                }
                break;
            }
        }
        let mut header: Vec<u8> = Vec::with_capacity(6 + attested.len() * 64);
        header.extend(b"ALB1");
        header.extend((attested.len() as u16).to_be_bytes());
        for (policy_id, root, _) in &attested {
            header.extend(*policy_id);
            header.extend(*root);
        }
        env::commit_slice(&header);
    }
    for op in ops {
        match op {
            InputOp::SigHash {
                user,
                data,
                pubkey_sig,
            } => {
                // Sha2-128s: pk = 2N = 32 bytes, then the 7856-byte signature.
                let (pubkey, sig) = pubkey_sig.split_at(32);
                for (i, data) in data.chunks_exact(32).enumerate() {
                    commit_op!(Op::Mint({
                        let mut s = sha3::Keccak256::new();
                        s.update(data);
                        s.update(&user);
                        s.update({
                            let mut s = sha3::Keccak256::new();
                            s.update(&sig);
                            s.update((i as u32).to_be_bytes());
                            s.finalize()
                        });
                        s.finalize().0
                    }));
                }
                commit_op!(Op::User {
                    id: user,
                    op: UserOp::CheckUserPubKey {
                        key: sha3::Keccak256::digest(pubkey).0,
                    }
                });
                let pubkey = slh_dsa::VerifyingKey::<slh_dsa::Sha2_128s>::try_from(pubkey).unwrap();
                let sig = slh_dsa::Signature::<slh_dsa::Sha2_128s>::try_from(sig).unwrap();
                assert!(pubkey.verify(&data, &sig).is_ok());
            }
            InputOp::Respond {
                user,
                ctr,
                funds_data,
                claim_data,
                cred,
                cred_sig,
                response,
            } => {
                let id = {
                    let mut s = sha3::Keccak256::new();
                    s.update(&user);
                    s.update(ctr.to_be_bytes());
                    s.update(&funds_data);
                    s.finalize().0
                };
                commit_op!(Op::CheckSig {
                    addr: RA,
                    hash: {
                        let mut s = sha3::Keccak256::new();
                        s.update(&cred.id);
                        s.update(&cred.user_id);
                        s.update(&user);
                        s.finalize().0
                    },
                    sig: cred_sig
                });
                let funds_data_hash = sha3::Keccak256::digest(&funds_data).0;
                macro_rules! request_user {
                    ($a:expr) => {
                        commit_op!(Op::Request {
                            id,
                            funds_data_hash,
                            op: $a
                        });
                    };
                }
                {
                    let key = sha3::Keccak256::digest(&cred.user_id).0;
                    pending_cells.push((user, key));
                    request_user!(UserOp::CheckUserPubKey { key });
                }
                let mut i = funds_data.into_iter();

                let mut s = Vec::new();
                let s = loop {
                    let b = i.next().unwrap();
                    if b == 0xff {
                        break String::from_utf8(s).unwrap();
                    }
                    s.push(b);
                };
                let challenge = statement_v2::passkey_challenge(&id, &s);
                webauthn::verify_authentication(&cred, &s, &challenge, &response)
                    .expect("passkey verification failed");
                let mut c = Cursor::new(claim_data);
                while let Some(op) = i.next() {
                    let mut op_root = [0u8; 32];
                    c.read_exact(&mut op_root).unwrap();
                    commit_op!(Op::CheckSig {
                        addr: RA,
                        hash: {
                            let mut s = sha3::Keccak256::new();
                            s.update(&op_root);
                            s.update(&[op]);
                            s.finalize().0
                        },
                        sig: {
                            let mut sig = [0u8; 4];
                            c.read_exact(&mut sig).unwrap();
                            let sig = u32::from_le_bytes(sig) as usize;
                            let mut sig = vec![0u8; sig];
                            c.read_exact(&mut sig).unwrap();
                            sig
                        }
                    });
                    let mut leaf = sha3::Keccak256::new();
                    match op {
                        0 => {
                            let blk = litecoin_lite::parse_block(&mut c).unwrap();
                            // Canonical statement rendering lives in statement-v2
                            // (minimal-length hex — matches proposeExterns on-chain;
                            // fixes the padded-hex latent bug for leading-zero hashes).
                            let stmt = statement_v2::render_statement_template(
                                statement_v2::TEMPLATE_LITECOIN_BLOCK_HASH,
                                &blk.hash,
                            );
                            let stmt_hash = statement_v2::keccak256(&[stmt.as_bytes()]);
                            if seen_stmts.insert(stmt_hash) {
                                request_user!(UserOp::VerifyStmt(stmt_hash));
                            }
                            let target: [u8; 32] = array::from_fn(|_| i.next().unwrap());
                            leaf.update(&target);
                            let mut amt: u64 = 0;
                            for (value, script_pubkey) in &blk.outputs {
                                if sha3::Keccak256::digest(script_pubkey).0 == target {
                                    amt += value;
                                }
                            }
                            amt += amt >> 5;
                            let mut amt_val = [0u8; 32];
                            amt_val[32 - 8..].copy_from_slice(&amt.to_be_bytes());
                            request_user!(UserOp::Send {
                                coin: CB_LTC,
                                amount: amt_val
                            });
                        }
                        _ => panic!("invalid op"),
                    }
                    let mut leaf = leaf.finalize().0;
                    let mut path = sha3::Keccak256::new();
                    path.update(&s);
                    let mut extra = [0u8; 32];
                    c.read_exact(&mut extra).unwrap();
                    path.update(&extra);
                    let path = path.finalize().0;
                    for i in 0..256 {
                        c.read_exact(&mut extra).unwrap();
                        let (l, r) = if path[i >> 3] >> (i & 7) & 1 != 0 {
                            (leaf, extra)
                        } else {
                            (extra, leaf)
                        };
                        leaf = {
                            let mut s = sha3::Keccak256::new();
                            s.update(&l);
                            s.update(&r);
                            s.finalize().0
                        };
                    }
                    assert_eq!(leaf, op_root);
                }
            }
            InputOp::RespondV2 {
                user,
                funds_data,
                claim_contents,
                cred,
                cred_sig,
                response,
            } => {
                let parsed = statement_v2::decode(&funds_data).expect("bad v2 envelope");
                let id = statement_v2::funding_request_id(&user, parsed.policy.nonce, &funds_data);
                // RA registration binding (on-chain CheckSig; enrollment-only, plan §5.6)
                {
                let __cs = Op::CheckSig {
                    addr: RA,
                    hash: statement_v2::keccak256(&[&cred.id, &cred.user_id, &user]),
                    sig: cred_sig
                };
                if let Op::CheckSig { addr, hash, sig } = &__cs {
                    pending_sigs.push((*addr, *hash, sig.clone()));
                }
                commit_op!(__cs);
            }
                let funds_data_hash = statement_v2::keccak256(&[&funds_data]);
                macro_rules! request_user {
                    ($a:expr) => {
                        commit_op!(Op::Request {
                            id,
                            funds_data_hash,
                            op: $a
                        });
                    };
                }
                {
                    let key = statement_v2::keccak256(&[&cred.user_id]);
                    pending_cells.push((user, key));
                    request_user!(UserOp::CheckUserPubKey { key });
                }
                // Platform passkey: the challenge binds (cell, nonce, statement, origin).
                let challenge = statement_v2::passkey_challenge(&id, &parsed.rp_id);
                webauthn::verify_authentication(&cred, &parsed.rp_id, &challenge, &response)
                    .expect("passkey verification failed");
                // Claims: evaluate text/RA inline; collect VerifyStmt commits so the
                // Settle lands FIRST (the statement settle pulls its fee from the Cell —
                // the Cell is only funded by the Settle; atomicity makes order safe).
                let mut contents = claim_contents.into_iter();
                let mut claims_valid = 0usize;
                let mut kinds_present: u8 = 0;
                let mut stmt_commits: Vec<[u8; 32]> = Vec::new();
                for claim in &parsed.claims {
                    match claim {
                        statement_v2::Claim::TextContent {
                            origin,
                            content_digest,
                            checks,
                        } => {
                            let content = contents.next().expect("missing claim content");
                            assert!(
                                statement_v2::origin_matches_rp_id(origin, &parsed.rp_id),
                                "text origin outside rpId"
                            );
                            assert_eq!(
                                statement_v2::sha256(&content),
                                *content_digest,
                                "text content digest mismatch"
                            );
                            assert!(
                                statement_v2::eval_text_checks(&content, checks),
                                "text checks failed"
                            );
                            kinds_present |= statement_v2::claim_kind_bit(0x01);
                            claims_valid += 1;
                        }
                        statement_v2::Claim::RegistryFact(stmt_hash) => {
                            if seen_stmts.insert(*stmt_hash) {
                                stmt_commits.push(*stmt_hash);
                            }
                            kinds_present |= statement_v2::claim_kind_bit(0x02);
                            claims_valid += 1;
                        }
                        statement_v2::Claim::RaAttested {
                            subject,
                            payload_digest,
                            signature,
                        } => {
                            {
                let __cs = Op::CheckSig {
                                addr: RA,
                                hash: statement_v2::keccak256(&[subject, payload_digest]),
                                sig: signature.clone()
                            };
                if let Op::CheckSig { addr, hash, sig } = &__cs {
                    pending_sigs.push((*addr, *hash, sig.clone()));
                }
                commit_op!(__cs);
            }
                            claims_valid += 1;
                        }
                        statement_v2::Claim::ExternStatement { template_id, params } => {
                            let stmt = statement_v2::render_statement_template(
                                *template_id,
                                params
                                    .as_slice()
                                    .try_into()
                                    .expect("extern params must be a 32-byte hash"),
                            );
                            let h = statement_v2::keccak256(&[stmt.as_bytes()]);
                            if seen_stmts.insert(h) {
                                stmt_commits.push(h);
                            }
                            kinds_present |= statement_v2::claim_kind_bit(0x04);
                            claims_valid += 1;
                        }
                    }
                }
                // Policy engine: with an attested policy document, enforce it (the
                // envelope's policyId must match the attestation); without one, only
                // the legacy policy-zero rule applies and the envelope's policyId must
                // be 0 (the Store requires a registered root for non-zero ids).
                let attestation = attested
                    .iter()
                    .find(|(policy_id, _, _)| policy_id == &parsed.policy.policy_id);
                match attestation {
                    Some((_, _, doc)) => {
                        statement_v2::enforce_policy(doc, &parsed.policy, claims_valid, kinds_present)
                            .expect("policy enforcement failed");
                    }
                    None => {
                        assert_eq!(
                            parsed.policy.policy_id, [0u8; 32],
                            "policy: non-zero policyId needs a policy attestation"
                        );
                        let (refund, reward) =
                            statement_v2::policy_zero_amounts(claims_valid, &parsed.policy)
                                .expect("policy: context required");
                        assert_eq!(refund, parsed.policy.refund, "policy: refund mismatch");
                        assert_eq!(reward, parsed.policy.reward, "policy: reward mismatch");
                    }
                }
                request_user!(UserOp::Settle {
                    coin: parsed.policy.coin,
                    refund: parsed.policy.refund,
                    reward: parsed.policy.reward
                });
                for stmt_hash in stmt_commits {
                    request_user!(UserOp::VerifyStmt(stmt_hash));
                }
                // User-declared effect ops (extension-built, id/funds-data-hash bound):
                env::commit_slice(&parsed.ops);
            }
            InputOp::PolicyAttestation { .. } => {
                // Handled in the header pass above (committed before all actions).
            }
            InputOp::SteelViews(decl) => {
                steel_decl = Some(decl);
            }
        }
    }
    if let Some(decl) = steel_decl {
        steel::run(decl, pending_sigs, pending_cells);
    }
}

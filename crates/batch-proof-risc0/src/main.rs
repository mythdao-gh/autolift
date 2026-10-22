use std::{
    array,
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read},
    time::SystemTime,
};

use litecoin::consensus::Decodable;
// hello-world/methods/guest/src/main.rs
use risc0_zkvm::guest::env::{self, FdReader, FdWriter};
use serde::{Deserialize, Serialize};
use sha3::{Digest, digest::typenum::Unsigned};
use slh_dsa::signature::Verifier;
use webauthn::{AuthenticatorAssertionResponse, Challenge, Credential, RelyingParty};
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

#[derive(Serialize, Deserialize)]
pub struct AuthenticatorAssertionResponse2 {
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
    pub credential_id: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
enum InputOp {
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
        cred: Credential,
        cred_sig: Vec<u8>,
        response: AuthenticatorAssertionResponse2,
    },
}

const RA: [u8; 20] = *include_bytes!("ra.bin");

const CB_LTC: [u8; 20] = hex_literal::hex!("cb17C9Db87B595717C857a08468793f5bAb6445F");

fn main() {
    let mut commit_buf: Vec<u8> = Vec::new();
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
    for _ in 0u32..env::read() {
        match env::read::<InputOp>() {
            InputOp::SigHash {
                user,
                data,
                pubkey_sig,
            } => {
                let (pubkey, sig) = pubkey_sig.split_at(64);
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
                let pubkey = slh_dsa::VerifyingKey::<slh_dsa::Shake256s>::try_from(pubkey).unwrap();
                let sig = slh_dsa::Signature::<slh_dsa::Shake256s>::try_from(sig).unwrap();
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
                request_user!(UserOp::CheckUserPubKey {
                    key: sha3::Keccak256::digest(&cred.user_id).0
                });
                let mut i = funds_data.into_iter();

                let mut s = Vec::new();
                let s = loop {
                    let b = i.next().unwrap();
                    if b == 0xff {
                        break String::from_utf8(s).unwrap();
                    }
                    s.push(b);
                };
                let rp = RelyingParty::new(&s, &format!("https://{s}"), &format!("AutoLift:{s}"));
                let mut hash = sha3::Keccak256::new();
                hash.update(&id);
                hash.update(s.as_bytes());
                let challenge = hash.finalize().0;
                let auth_result = rp
                    .verify_authentication(
                        &cred,
                        &Challenge {
                            bytes: { challenge.into_iter().collect() },
                            created_at: SystemTime::now(),
                        },
                        &match response {
                            AuthenticatorAssertionResponse2 {
                                client_data_json,
                                authenticator_data,
                                signature,
                                user_handle,
                                credential_id,
                            } => AuthenticatorAssertionResponse {
                                client_data_json,
                                authenticator_data,
                                signature,
                                user_handle,
                                credential_id,
                            },
                        },
                    )
                    .unwrap();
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
                            let blk = litecoin::Block::consensus_decode(&mut c).unwrap();
                            request_user!(UserOp::VerifyStmt({
                                let mut s = sha3::Keccak256::new();
                                s.update("The following is a valid Litecoin block hash:");
                                s.update("0x");
                                s.update(&hex::encode(blk.block_hash()));
                                s.finalize().0
                            }));
                            let target: [u8; 32] = array::from_fn(|_| i.next().unwrap());
                            leaf.update(&target);
                            let mut amt = 0;
                            for t in blk.txdata {
                                for o in t.output {
                                    if sha3::Keccak256::digest(o.script_pubkey.to_bytes()).0
                                        == target
                                    {
                                        amt += o.value.to_sat();
                                    }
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
        }
    }
}

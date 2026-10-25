//! Host runner for the batch-proof guest (T-8.7).
//!
//! Subcommands:
//!   build                     — builds the guest ELF for the zkVM target and prints
//!                               its image id (the value Store.setConfig takes).
//!   run <input.bin> [--prove] — executes the guest over the input file (bincode
//!                               Vec<InputOp> via risc0's serde codec) and prints the
//!                               journal (= the on-chain actions bytes) as hex. With
//!                               --prove, also produces a real receipt (slow on CPU).
//!   image-id                  — prints the image id of the already-built guest ELF.
//!
//! The journal is what `Store.applyActionsZK(policyId, actions, coinOwner, seal)`
//! consumes: `sha256(journal)` is the verified journal digest, and the seal is the
//! receipt's (dev-mode or real).

use std::path::PathBuf;
use std::process::Command;

use risc0_zkvm::{ExecutorEnv, ProverOpts, default_executor, default_prover};
use statement_v2::io::InputOp;

// Built by build.rs via risc0-build (official builder — handles the zkVM memory layout).
include!(concat!(env!("OUT_DIR"), "/methods.rs"));

fn image_id_hex() -> String {
    let words: Vec<u8> = BATCH_PROOF_RISC0_ID.iter().flat_map(|w| w.to_le_bytes()).collect();
    format!("0x{}", hex::encode(words))
}

fn guest_elf() -> &'static [u8] {
    BATCH_PROOF_RISC0_ELF
}

fn env_for(ops: &[InputOp]) -> ExecutorEnv<'static> {
    let mut builder = ExecutorEnv::builder();
    // The guest reads `for _ in 0u32..env::read()` then one InputOp per iteration.
    builder.write(&(ops.len() as u32)).unwrap();
    for op in ops {
        builder.write(op).unwrap();
    }
    builder.build().unwrap()
}

fn read_input(path: &str) -> Vec<InputOp> {
    let bytes = std::fs::read(path).expect("input file unreadable");
    // risc0's serde codec (bincode-flavored): the file is a serialized Vec<InputOp>.
    risc0_zkvm::serde::from_slice(&bytes).expect("input is not a serialized Vec<InputOp>")
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).expect("bad hex")
}

/// `encode <input.json> <output.bin>`: hex-JSON → the guest's input bytes. The JSON is
/// a list of op objects (field names match statement_v2::io), e.g.
/// {"op":"respondV2","user":"0x…","funds_data":"0x…","claim_contents":["0x…"],
///  "cred":{"id":"0x…","user_id":"0x…","pubkey_x":"0x…","pubkey_y":"0x…"},
///  "cred_sig":"0x…","response":{"client_data_json":"0x…","authenticator_data":"0x…",
///  "signature":"0x…","user_handle":"0x…"|null,"credential_id":"0x…"}}
/// or {"op":"sigHash","user":"0x…","data":"0x…","pubkey_sig":"0x…"}.
fn encode_input(input: &str, output: &str) {
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(input).expect("input unreadable"))
            .expect("bad input json");
    let arr = json.as_array().expect("input json must be a list of ops");
    let mut ops = Vec::new();
    for item in arr {
        let op = match item["op"].as_str().expect("op field") {
            "sigHash" => InputOp::SigHash {
                user: unhex(item["user"].as_str().unwrap()).try_into().unwrap(),
                data: unhex(item["data"].as_str().unwrap()),
                pubkey_sig: unhex(item["pubkey_sig"].as_str().unwrap()),
            },
            "respond" => InputOp::Respond {
                user: unhex(item["user"].as_str().unwrap()).try_into().unwrap(),
                ctr: item["ctr"].as_u64().unwrap(),
                funds_data: unhex(item["funds_data"].as_str().unwrap()),
                claim_data: unhex(item["claim_data"].as_str().unwrap()),
                cred: cred_from(&item["cred"]),
                cred_sig: unhex(item["cred_sig"].as_str().unwrap()),
                response: response_from(&item["response"]),
            },
            "respondV2" => InputOp::RespondV2 {
                user: unhex(item["user"].as_str().unwrap()).try_into().unwrap(),
                funds_data: unhex(item["funds_data"].as_str().unwrap()),
                claim_contents: item["claim_contents"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| unhex(c.as_str().unwrap()))
                    .collect(),
                cred: cred_from(&item["cred"]),
                cred_sig: unhex(item["cred_sig"].as_str().unwrap()),
                response: response_from(&item["response"]),
            },
            other => panic!("unknown op {other}"),
        };
        ops.push(op);
    }
    let words = risc0_zkvm::serde::to_vec(&ops).expect("serialize failed");
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend(w.to_le_bytes());
    }
    std::fs::write(output, bytes).expect("output unwritable");
    println!("wrote {} ops to {output}", ops.len());
}

fn cred_from(v: &serde_json::Value) -> statement_v2::io::PasskeyCredential {
    statement_v2::io::PasskeyCredential {
        id: unhex(v["id"].as_str().unwrap()),
        user_id: unhex(v["user_id"].as_str().unwrap()),
        pubkey_x: unhex(v["pubkey_x"].as_str().unwrap()).try_into().unwrap(),
        pubkey_y: unhex(v["pubkey_y"].as_str().unwrap()).try_into().unwrap(),
    }
}

fn response_from(v: &serde_json::Value) -> statement_v2::io::PasskeyAssertion {
    statement_v2::io::PasskeyAssertion {
        client_data_json: unhex(v["client_data_json"].as_str().unwrap()),
        authenticator_data: unhex(v["authenticator_data"].as_str().unwrap()),
        signature: unhex(v["signature"].as_str().unwrap()),
        user_handle: v["user_handle"].as_str().map(unhex),
        credential_id: unhex(v["credential_id"].as_str().unwrap()),
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("image-id") => println!("{}", image_id_hex()),
        Some("encode") => {
            let input = args.next().expect("encode needs an input json file");
            let output = args.next().expect("encode needs an output file");
            encode_input(&input, &output);
        }
        Some("run") => {
            let input = args.next().expect("run needs an input file");
            let prove = args.any(|a| a == "--prove");
            let ops = read_input(&input);
            let elf = guest_elf();
            let env = env_for(&ops);
            if prove {
                let receipt = default_prover()
                    .prove_with_opts(env, &elf, &ProverOpts::default())
                    .expect("proving failed")
                    .receipt;
                let journal = receipt.journal.bytes.clone();
                println!("journal: 0x{}", hex::encode(&journal));
                println!("image id: {}", image_id_hex());
                let words = risc0_zkvm::serde::to_vec(&receipt.inner).unwrap();
                let mut bytes = Vec::with_capacity(words.len() * 4);
                for w in words {
                    bytes.extend(w.to_le_bytes());
                }
                println!("receipt: 0x{}", hex::encode(bytes));
            } else {
                let session = default_executor().execute(env, &elf).expect("execution failed");
                println!("journal: 0x{}", hex::encode(&session.journal.bytes));
                println!("cycles: {}", session.cycles());
                println!("image id: {}", image_id_hex());
            }
        }
        _ => {
            eprintln!(
                "usage: batch-proof-host image-id | run <input.bin> [--prove] (the guest builds via build.rs)"
            );
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slh_dsa::signature::{Keypair, SignatureEncoding, Signer};
    use slh_dsa::{Signature, SigningKey, VerifyingKey};
    use statement_v2::io::InputOp;

    /// Executes the guest (execute-only) over a SigHash input: the SLH-DSA signature is
    /// really verified in-guest, and the journal must be the committed Mint/CheckPubKey
    /// op stream. This is the CI gate that the guest binary and its input codec agree.
    #[test]
    fn sighash_executes_and_commits() {
        let sk = SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(
            &[0x11; 16], &[0x22; 16], &[0x33; 16],
        );
        let vk = sk.verifying_key();
        let data = b"hello autolift".to_vec();
        let sig = sk.sign(&data);
        let mut pubkey_sig = vk.to_bytes().to_vec();
        pubkey_sig.extend(sig.to_bytes());

        let user = [0x11u8; 20];
        let ops = vec![InputOp::SigHash {
            user,
            data: data.clone(),
            pubkey_sig: pubkey_sig.clone(),
        }];
        let elf = guest_elf();
        let session = default_executor()
            .execute(env_for(&ops), &elf)
            .expect("guest execution failed");

        // Expected journal: "hello autolift" is 14 bytes — the guest's
        // chunks_exact(32) mints no sig bits for a sub-chunk message, so the journal is
        // just CheckUserPubKey: op 3 ‖ user (20) ‖ sub-op 2 ‖ keccak256(pubkey).
        let journal = session.journal.bytes.clone();
        let mut expected = vec![3u8];
        expected.extend(user);
        expected.push(2u8);
        expected.extend(statement_v2::keccak256(&[&pubkey_sig[..32]]));
        assert_eq!(journal, expected, "journal must be the committed op stream");
    }
}

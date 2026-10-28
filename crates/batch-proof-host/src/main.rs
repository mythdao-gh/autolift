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
//!   run <input.bin> [--prove] [--steel steel.json --rpc URL]
//!                             — with --steel, appends a SteelViews op (the JSON
//!                               declares the checks), builds the Steel env from the
//!                               RPC at the latest block (preflighting every declared
//!                               view call), and feeds it as a trailing typed read.
//!   steel-config-id --chain-id N --spec cancun|prague
//!                             — prints the Steel chain-config digest (the value
//!                               Store.setSteelConfigId takes).
//!   serve --port N [--rpc URL] [--prove]
//!                             — the remote prover: POST /prove with a batch of ops
//!                               (the encode JSON format) → one guest execution (many
//!                               users' requests, one VM call) → the journal hex.
//!                               With --rpc, a Steel declaration is built from the
//!                               ops' accumulated view checks… the caller passes
//!                               steel.json content as the "steel" field instead.
//!
//! The journal is what `Store.applyActionsZK(policyId, actions, coinOwner, seal)`
//! consumes: `sha256(journal)` is the verified journal digest, and the seal is the
//! receipt's (dev-mode or real).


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

fn read_input(path: &str) -> Vec<InputOp> {
    let bytes = std::fs::read(path).expect("input file unreadable");
    // risc0's serde codec (bincode-flavored): the file is a serialized Vec<InputOp>.
    risc0_zkvm::serde::from_slice(&bytes).expect("input is not a serialized Vec<InputOp>")
}

fn flag_value_opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .map(|i| args[i + 1].clone())
}
fn flag_value(args: &[String], name: &str) -> String {
    flag_value_opt(args, name).unwrap_or_else(|| panic!("missing {name}"))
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
        ops.push(op_from_json(item));
    }
    let words = risc0_zkvm::serde::to_vec(&ops).expect("serialize failed");
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend(w.to_le_bytes());
    }
    std::fs::write(output, bytes).expect("output unwritable");
    println!("wrote {} ops to {output}", ops.len());
}

fn op_from_json(item: &serde_json::Value) -> InputOp {
    {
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
            "policy" => InputOp::PolicyAttestation {
                policy_id: unhex(item["policy_id"].as_str().unwrap()).try_into().unwrap(),
                data: unhex(item["data"].as_str().unwrap()),
                proof: item["proof"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| unhex(p.as_str().unwrap()).try_into().unwrap())
                    .collect(),
                index: item["index"].as_u64().unwrap(),
            },
            other => panic!("unknown op {other}"),
        };
        op
    }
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

/// Steel migration (OQ-13): the JSON declaration file.
/// {"chainId":31337,"spec":"prague","store":"0x…","cells":["0x…"],
///  "sigs":[{"addr":"0x…","digest":"0x…","sig":"0x…","contract":false}]}
fn steel_decl_from_json(path: &str) -> statement_v2::io::SteelViews {
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("steel json unreadable"))
            .expect("bad steel json");
    steel_decl_from_value(&json)
}

fn steel_decl_from_value(json: &serde_json::Value) -> statement_v2::io::SteelViews {
    let spec = json["spec"].as_str().expect("spec");
    statement_v2::io::SteelViews {
        chain_id: json["chainId"].as_u64().expect("chainId"),
        spec_id: match spec {
            "cancun" => 0,
            "prague" => 1,
            other => panic!("unknown spec {other}"),
        },
        store: unhex(json["store"].as_str().expect("store")).try_into().unwrap(),
        cells: json["cells"]
            .as_array()
            .expect("cells")
            .iter()
            .map(|c| unhex(c.as_str().unwrap()).try_into().unwrap())
            .collect(),
        sigs: json["sigs"]
            .as_array()
            .expect("sigs")
            .iter()
            .map(|s| statement_v2::io::SteelSigDecl {
                addr: unhex(s["addr"].as_str().unwrap()).try_into().unwrap(),
                digest: unhex(s["digest"].as_str().unwrap()).try_into().unwrap(),
                sig: unhex(s["sig"].as_str().unwrap()),
                contract: s["contract"].as_bool().unwrap(),
            })
            .collect(),
    }
}

fn steel_spec(chain_id: u64, spec_id: u8) -> risc0_steel::ethereum::EthChainSpec {
    use risc0_steel::revm::primitives::hardfork::SpecId;
    risc0_steel::config::ChainSpec::new_single(
        chain_id,
        match spec_id {
            0 => SpecId::CANCUN,
            1 => SpecId::PRAGUE,
            s => panic!("unsupported spec id {s}"),
        },
    )
}

/// Builds the Steel env at the latest block, preflighting every declared view call
/// (only preflighted state is available to the guest). Returns the guest input.
async fn steel_env_input(
    decl: &statement_v2::io::SteelViews,
    rpc_url: &str,
) -> risc0_steel::ethereum::EthEvmInput {
    use alloy_primitives::{Address, B256, Bytes};
    use alloy_sol_types::sol;
    use risc0_steel::{Contract, ethereum::EthEvmEnv};
    sol! {
        interface IStoreViews {
            function cellPubKeys(address cell) external view returns (bytes);
        }
        interface IERC1271 {
            function isValidSignature(bytes32 hash, bytes signature) external view returns (bytes4);
        }
    }
    let spec = steel_spec(decl.chain_id, decl.spec_id);
    let mut env = EthEvmEnv::builder()
        .rpc(rpc_url.parse().expect("bad rpc url"))
        .chain_spec(&spec)
        .build()
        .await
        .expect("steel env build failed");
    let store = Address::from(decl.store);
    for cell in &decl.cells {
        let call = IStoreViews::cellPubKeysCall {
            cell: Address::from(*cell),
        };
        Contract::preflight(store, &mut env)
            .call_builder(&call)
            .call()
            .await
            .expect("cellPubKeys preflight failed");
    }
    for s in decl.sigs.iter().filter(|s| s.contract) {
        let call = IERC1271::isValidSignatureCall {
            hash: B256::from(s.digest),
            signature: Bytes::from(s.sig.clone()),
        };
        Contract::preflight(Address::from(s.addr), &mut env)
            .call_builder(&call)
            .call()
            .await
            .expect("isValidSignature preflight failed");
    }
    env.into_input().await.expect("steel input failed")
}

/// `serve`: the remote prover AND submitter. POST /prove with
/// {"ops": [<encode op objects>], "steel": <steel decl object>} — the request joins the
/// OPEN batch; when the batch closes (max size or window), one guest execution covers
/// every request in it, the journal applies on-chain server-side (with --store +
/// --submit-key), and every waiter gets the same {"journal", "txHash"} — one VM call,
/// one proof verification, one transaction for many users.
///
/// Dev mode (--dev) executes without proving and submits with the dummy seal "0x01"
/// (mock verifiers only). Keep the listener trusted: ops carry user data and proving
/// is expensive.
struct BatchEntry {
    ops: Vec<InputOp>,
    steel: Option<statement_v2::io::SteelViews>,
    respond: std::sync::mpsc::Sender<Result<(String, Option<String>), String>>,
}

struct BatchState {
    entries: Vec<BatchEntry>,
    open: bool,
    /// Bumped each time a batch is taken early (max size); a window closer only fires
    /// for the generation that armed it.
    generation: u64,
}

struct ServeConfig {
    rpc: Option<String>,
    prove: bool,
    dev: bool,
    store: Option<[u8; 20]>,
    submit_key: Option<String>,
    coin_owner: Option<[u8; 20]>,
    batch_window_ms: u64,
    batch_max: usize,
}

/// Process one closed batch: merge the ops (policy attestations deduped and moved to
/// the front, then the action ops in arrival order; steel declarations merged by
/// union), execute/prove once, and submit the apply on-chain when configured.
fn process_batch(
    parts: Vec<(Vec<InputOp>, Option<statement_v2::io::SteelViews>)>,
    cfg: &ServeConfig,
) -> Result<(String, Option<String>), String> {
    let mut attestations: Vec<InputOp> = Vec::new();
    let mut seen_attestations: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
    let mut actions: Vec<InputOp> = Vec::new();
    let mut steel: Option<statement_v2::io::SteelViews> = None;
    let mut had_steel = false;
    for (entry_ops, entry_steel) in parts {
        for op in entry_ops {
            match op {
                InputOp::PolicyAttestation { .. } => {
                    let key = risc0_zkvm::serde::to_vec(&op)
                        .unwrap()
                        .iter()
                        .flat_map(|w| w.to_le_bytes())
                        .collect::<Vec<u8>>();
                    if seen_attestations.insert(key) {
                        attestations.push(op);
                    }
                }
                other => actions.push(other),
            }
        }
        if let Some(decl) = entry_steel {
            had_steel = true;
            match &mut steel {
                None => steel = Some(decl),
                Some(acc) => {
                    assert_eq!(
                        acc.chain_id, decl.chain_id,
                        "batch: chain id mismatch across requests"
                    );
                    assert_eq!(acc.spec_id, decl.spec_id, "batch: spec mismatch");
                    assert_eq!(acc.store, decl.store, "batch: store mismatch");
                    for c in decl.cells {
                        if !acc.cells.contains(&c) {
                            acc.cells.push(c);
                        }
                    }
                    for s in decl.sigs {
                        if !acc.sigs.iter().any(|x| {
                            x.addr == s.addr && x.digest == s.digest && x.sig == s.sig
                        }) {
                            acc.sigs.push(s);
                        }
                    }
                }
            }
        }
    }
    let mut ops = attestations;
    ops.extend(actions);

    let mut builder = ExecutorEnv::builder();
    if let Some(decl) = steel {
        let rpc = cfg.rpc.clone().ok_or("steel requested but no --rpc")?;
        let input = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(steel_env_input(&decl, &rpc));
        ops.push(InputOp::SteelViews(decl));
        builder.write(&(ops.len() as u32)).unwrap();
        for op in &ops {
            builder.write(op).unwrap();
        }
        builder.write(&input).unwrap();
    } else {
        builder.write(&(ops.len() as u32)).unwrap();
        for op in &ops {
            builder.write(op).unwrap();
        }
    }
    let env = builder.build().map_err(|e| e.to_string())?;
    let elf = guest_elf();
    let (journal, seal) = if cfg.prove {
        let receipt = default_prover()
            .prove_with_opts(env, elf, &ProverOpts::default())
            .map_err(|e| e.to_string())?
            .receipt;
        let seal = receipt
            .inner
            .groth16()
            .map_err(|e| e.to_string())?
            .seal
            .clone();
        (receipt.journal.bytes.clone(), seal)
    } else {
        if !cfg.dev {
            return Err("execute-only mode needs --dev".into());
        }
        let session = default_executor()
            .execute(env, elf)
            .map_err(|e| e.to_string())?;
        (session.journal.bytes.clone(), vec![0x01])
    };
    let journal_hex = format!("0x{}", hex::encode(&journal));

    // Server-side submission: preflight the apply (a false statement / guard failure
    // surfaces here without burning the batch), then send it.
    let tx_hash = match (cfg.store, &cfg.submit_key, cfg.coin_owner) {
        (Some(store), Some(key), Some(coin_owner)) => {
            let rpc = cfg.rpc.clone().ok_or("submit needs --rpc")?;
            Some(tokio::runtime::Runtime::new().unwrap().block_on(submit_apply(
                &rpc, store, key, coin_owner, &journal, &seal, had_steel,
            ))?)
        }
        _ => None,
    };
    Ok((journal_hex, tx_hash))
}

/// Preflight + send applyActionsZK(journal, coinOwner, seal, steel) from the submit key.
async fn submit_apply(
    rpc: &str,
    store: [u8; 20],
    key: &str,
    coin_owner: [u8; 20],
    journal: &[u8],
    seal: &[u8],
    steel: bool,
) -> Result<String, String> {
    use alloy::network::TransactionBuilder;
    use alloy::primitives::{Address, Bytes};
    use alloy::providers::{Provider, ProviderBuilder};
    use alloy::rpc::types::TransactionRequest;
    use alloy::signers::local::PrivateKeySigner;
    use alloy_sol_types::{SolCall, sol};

    sol! {
        function applyActionsZK(bytes journal, address coinOwner, bytes proof, bool steel);
    }
    let signer: PrivateKeySigner = key.parse().map_err(|e| format!("bad key: {e}"))?;
    let provider = ProviderBuilder::new()
        .wallet(signer)
        .connect_http(rpc.parse().map_err(|e| format!("bad rpc url: {e}"))?);
    let calldata = applyActionsZKCall {
        journal: Bytes::from(journal.to_vec()),
        coinOwner: alloy::primitives::Address::from(coin_owner),
        proof: Bytes::from(seal.to_vec()),
        steel,
    }
    .abi_encode();
    let tx = TransactionRequest::default()
        .with_to(Address::from(store))
        .with_input(Bytes::from(calldata));
    // Preflight: surface a revert before burning the batch's gas.
    provider
        .call(tx.clone())
        .await
        .map_err(|e| format!("apply preflight reverted: {e}"))?;
    let pending = provider
        .send_transaction(tx)
        .await
        .map_err(|e| format!("apply submit failed: {e}"))?;
    let receipt = pending
        .get_receipt()
        .await
        .map_err(|e| format!("apply receipt failed: {e}"))?;
    if !receipt.status() {
        return Err("apply reverted on-chain".into());
    }
    Ok(format!("{:#x}", receipt.transaction_hash))
}

fn serve(port: u16, cfg: ServeConfig) {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).expect("bind failed");
    eprintln!(
        "batch-proof-host serving on 127.0.0.1:{port} (window {}ms, max {})",
        cfg.batch_window_ms, cfg.batch_max
    );
    let cfg = Arc::new(cfg);
    let state: Arc<Mutex<BatchState>> =
        Arc::new(Mutex::new(BatchState { entries: Vec::new(), open: false, generation: 0 }));
    for stream in listener.incoming() {
        let mut stream = stream.expect("accept");
        let state = state.clone();
        let cfg = cfg.clone();
        std::thread::spawn(move || {
            // Read the header block, then exactly content-length body bytes (the
            // client keeps the connection open — read_to_end would deadlock).
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut body_start = None;
            let mut content_length = 0usize;
            loop {
                let n = stream.read(&mut chunk).expect("read");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if body_start.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                        for line in head.split("\r\n") {
                            if let Some(v) = line.strip_prefix("content-length:") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                        body_start = Some(pos + 4);
                    }
                }
                if let Some(start) = body_start {
                    if buf.len() >= start + content_length {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&buf);
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
            // Health check: echoes the configured store so callers can tell a fresh
            // server from a stale one squatting on the port.
            if text.starts_with("GET /health") {
                let json = format!(
                    "{{\"ok\": true, \"store\": \"{}\"}}",
                    cfg.store.map(hex::encode).unwrap_or_default()
                );
                let out = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{json}",
                    json.len()
                );
                stream.write_all(out.as_bytes()).ok();
                return;
            }
            let mut respond = |code: &str, json: String| {
                let out = format!(
                    "HTTP/1.1 {code}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{json}",
                    json.len()
                );
                stream.write_all(out.as_bytes()).ok();
            };

            let entry = (|| -> Result<(Vec<InputOp>, Option<statement_v2::io::SteelViews>), String> {
                let json: serde_json::Value =
                    serde_json::from_str(body).map_err(|e| format!("bad json: {e}"))?;
                let mut ops: Vec<InputOp> = Vec::new();
                for item in json["ops"].as_array().ok_or("ops must be a list")? {
                    ops.push(op_from_json(item));
                }
                Ok((ops, json.get("steel").map(steel_decl_from_value)))
            })();
            let (ops, steel) = match entry {
                Ok(v) => v,
                Err(e) => {
                    respond("400 Bad Request", format!("{{\"error\": \"{}\"}}", e.replace('"', "'")));
                    return;
                }
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let entry = BatchEntry { ops, steel, respond: tx };

            // Enqueue; the first entry of a batch arms the window closer.
            {
                let mut st = state.lock().unwrap();
                st.entries.push(entry);
                if !st.open {
                    st.open = true;
                    let generation = st.generation;
                    let state = state.clone();
                    let cfg = cfg.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(cfg.batch_window_ms));
                        close_and_process(state, cfg, generation);
                    });
                }
                if st.entries.len() >= cfg.batch_max {
                    st.open = false;
                    st.generation += 1; // disarm the window closer
                    let entries = std::mem::take(&mut st.entries);
                    let cfg = cfg.clone();
                    std::thread::spawn(move || finish_batch(entries, cfg));
                }
            }
            // Wait for the batch outcome.
            match rx.recv() {
                Ok(Ok((journal, tx_hash))) => respond(
                    "200 OK",
                    match tx_hash {
                        Some(tx) => format!("{{\"journal\": \"{journal}\", \"txHash\": \"{tx}\", \"status\": \"applied\"}}"),
                        None => format!("{{\"journal\": \"{journal}\", \"status\": \"proved\"}}"),
                    },
                ),
                Ok(Err(e)) => respond("400 Bad Request", format!("{{\"error\": \"{}\"}}", e.replace('"', "'"))),
                Err(_) => respond("500 Internal Server Error", "{\"error\": \"batch dropped\"}".into()),
            }
        });
    }
}

fn close_and_process(
    state: std::sync::Arc<std::sync::Mutex<BatchState>>,
    cfg: std::sync::Arc<ServeConfig>,
    generation: u64,
) {
    let entries = {
        let mut st = state.lock().unwrap();
        if !st.open || st.generation != generation {
            return; // already taken (batch max fired) or superseded
        }
        st.open = false;
        st.generation += 1;
        std::mem::take(&mut st.entries)
    };
    finish_batch(entries, cfg);
}

fn finish_batch(entries: Vec<BatchEntry>, cfg: std::sync::Arc<ServeConfig>) {
    if entries.is_empty() {
        return;
    }
    let (responders, parts): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .map(|e| (e.respond, (e.ops, e.steel)))
        .unzip();
    let result = process_batch(parts, &cfg);
    for tx in responders {
        let _ = tx.send(result.clone());
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("image-id") => println!("{}", image_id_hex()),
        Some("serve") => {
            let port: u16 = flag_value(&args, "--port").parse().expect("port");
            let cfg = ServeConfig {
                rpc: flag_value_opt(&args, "--rpc"),
                prove: args.iter().any(|a| a == "--prove"),
                dev: args.iter().any(|a| a == "--dev"),
                store: flag_value_opt(&args, "--store")
                    .map(|s| unhex(&s).try_into().unwrap()),
                submit_key: flag_value_opt(&args, "--submit-key"),
                coin_owner: flag_value_opt(&args, "--coin-owner")
                    .map(|s| unhex(&s).try_into().unwrap()),
                batch_window_ms: flag_value_opt(&args, "--batch-window-ms")
                    .map(|v| v.parse().unwrap())
                    .unwrap_or(2000),
                batch_max: flag_value_opt(&args, "--batch-max")
                    .map(|v| v.parse().unwrap())
                    .unwrap_or(8),
            };
            serve(port, cfg);
        }
        Some("policy-root") => {
            // policy-root <policies.json> — JSON: [{"policy_id":"0x…","data":"0x…"},…]
            // Prints each leaf and the Merkle root (sorted-pair tree over leaves).
            let path = args.get(1).cloned().expect("policy-root needs a json file");
            let json: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(path).expect("unreadable"))
                    .expect("bad json");
            let mut leaves: Vec<([u8; 32], [u8; 32])> = json
                .as_array()
                .expect("list")
                .iter()
                .map(|e| {
                    let policy_id: [u8; 32] =
                        unhex(e["policy_id"].as_str().unwrap()).try_into().unwrap();
                    let data = unhex(e["data"].as_str().unwrap());
                    (policy_id, statement_v2::policy_leaf(&policy_id, &data))
                })
                .collect();
            leaves.sort_by_key(|(id, _)| *id);
            // Perfect binary tree: zero-leaf padding to a power of two, so every level
            // has a sibling and the guest's index-bit fold matches.
            let leaves_only: Vec<[u8; 32]> = leaves.iter().map(|(_, l)| *l).collect();
            let mut n = 1usize;
            while n < leaves_only.len() {
                n *= 2;
            }
            let mut padded = leaves_only.clone();
            padded.resize(n, [0u8; 32]);
            let mut level = padded.clone();
            let mut levels: Vec<Vec<[u8; 32]>> = vec![level.clone()];
            while level.len() > 1 {
                let mut next = Vec::new();
                for pair in level.chunks(2) {
                    next.push(statement_v2::keccak256(&[&pair[0], &pair[1]]));
                }
                levels.push(next.clone());
                level = next;
            }
            for (i, _) in leaves_only.iter().enumerate() {
                let mut proof = Vec::new();
                let mut idx = i;
                for lvl in &levels[..levels.len() - 1] {
                    proof.push(lvl[idx ^ 1]);
                    idx >>= 1;
                }
                let proof_hex: Vec<String> =
                    proof.iter().map(|p| format!("0x{}", hex::encode(p))).collect();
                println!("proof[{}]: [{}]", i, proof_hex.join(", "));
            }
                        println!("root: 0x{}", hex::encode(level[0]));
        }
        Some("steel-config-id") => {
            let chain_id: u64 = flag_value(&args, "--chain-id").parse().expect("chain id");
            let spec = flag_value(&args, "--spec");
            let spec_id = match spec.as_str() {
                "cancun" => 0,
                "prague" => 1,
                other => panic!("unknown spec {other}"),
            };
            println!("{:#x}", steel_spec(chain_id, spec_id).digest());
        }
        Some("encode") => {
            let input = args.get(1).cloned().expect("encode needs an input json file");
            let output = args.get(2).cloned().expect("encode needs an output file");
            encode_input(&input, &output);
        }
        Some("run") => {
            let input = args.get(1).cloned().expect("run needs an input file");
            let prove = args.iter().any(|a| a == "--prove");
            let mut ops = read_input(&input);
            let elf = guest_elf();
            let mut builder = ExecutorEnv::builder();
            if let Ok(steel_path) = std::env::var("STEEL_JSON").or_else(|_| {
                flag_value_opt(&args, "--steel").ok_or(std::env::VarError::NotPresent)
            }) {
                let rpc = flag_value(&args, "--rpc");
                let decl = steel_decl_from_json(&steel_path);
                let input = tokio::runtime::Runtime::new()
                    .unwrap()
                    .block_on(steel_env_input(&decl, &rpc));
                ops.push(InputOp::SteelViews(decl));
                builder.write(&(ops.len() as u32)).unwrap();
                for op in &ops {
                    builder.write(op).unwrap();
                }
                builder.write(&input).unwrap();
            } else {
                builder.write(&(ops.len() as u32)).unwrap();
                for op in &ops {
                    builder.write(op).unwrap();
                }
            }
            let env = builder.build().unwrap();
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
                "usage: batch-proof-host image-id | steel-config-id --chain-id N --spec S | run <input.bin> [--prove] [--steel steel.json --rpc URL]"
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
        let mut builder = ExecutorEnv::builder();
        builder.write(&(ops.len() as u32)).unwrap();
        for op in &ops {
            builder.write(op).unwrap();
        }
        let session = default_executor()
            .execute(builder.build().unwrap(), &elf)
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

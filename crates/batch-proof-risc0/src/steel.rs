//! Steel migration (plan §3.6/OQ-13): verify the pure view checks (CheckSig,
//! CheckUserPubKey) in-guest against a Steel-committed block, then append the
//! 96-byte Steel commitment to the journal so the Store skips the on-chain re-checks.
//!
//! The host declares the checks (SteelViews op); the guest requires the declarations
//! to equal the checks it actually committed (set equality) — a host cannot smuggle an
//! unchecked op past this. The Steel env input follows the op stream as a separate
//! typed read.

use alloy_primitives::{Address, B256, Bytes};
use alloy_sol_types::sol;
use risc0_steel::{
    config::ChainSpec,
    ethereum::EthEvmInput,
    revm::primitives::hardfork::SpecId,
    Contract,
};
use risc0_zkvm::guest::env;
use statement_v2::{io::SteelViews, keccak256};

sol! {
    interface IStoreViews {
        function cellPubKeys(address cell) external view returns (bytes);
    }
    interface IERC1271 {
        function isValidSignature(bytes32 hash, bytes signature) external view returns (bytes4);
    }
}

/// The ERC-1271 magic value.
const MAGIC1271: [u8; 4] = [0x16, 0x26, 0xba, 0x7e];

/// secp256k1 ecrecover (EOA CheckSig): sig is r‖s‖v with v ∈ {0,1,27,28}.
fn ecrecover_addr(hash: &[u8; 32], sig: &[u8]) -> [u8; 20] {
    assert!(sig.len() == 65, "ecrecover: sig must be 65 bytes");
    let v = sig[64];
    let y_odd = match v {
        27 | 0 => false,
        28 | 1 => true,
        _ => panic!("ecrecover: bad v"),
    };
    let signature = k256::ecdsa::Signature::from_slice(&sig[..64]).expect("ecrecover: bad sig");
    let recid = k256::ecdsa::RecoveryId::new(y_odd, false);
    let vk = k256::ecdsa::VerifyingKey::recover_from_prehash(hash, &signature, recid)
        .expect("ecrecover: recovery failed");
    let point = vk.to_encoded_point(false);
    let h = keccak256(&[&point.as_bytes()[1..]]);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..]);
    out
}

/// Run all pending view checks against the Steel-committed block and commit the
/// commitment LAST (journal = actions ‖ commitment — the Store slices the tail).
pub fn run(
    decl: SteelViews,
    pending_sigs: Vec<([u8; 20], [u8; 32], Vec<u8>)>,
    pending_cells: Vec<([u8; 20], [u8; 32])>,
) {
    let input: EthEvmInput = env::read();
    let spec_id = match decl.spec_id {
        0 => SpecId::CANCUN,
        1 => SpecId::PRAGUE,
        s => panic!("unsupported spec id {s}"),
    };
    let spec = ChainSpec::new_single(decl.chain_id, spec_id);
    let evm = input.into_env(&spec);

    // Declarations must cover exactly the committed checks (set equality, both sides
    // sorted): nothing extra, nothing missing.
    let mut decl_cells = decl.cells.clone();
    decl_cells.sort();
    let mut pend_cells: Vec<[u8; 20]> = pending_cells.iter().map(|(c, _)| *c).collect();
    pend_cells.sort();
    assert_eq!(decl_cells, pend_cells, "steel: cell declarations mismatch");

    let mut decl_sigs: Vec<([u8; 20], [u8; 32], Vec<u8>, bool)> = decl
        .sigs
        .iter()
        .map(|d| (d.addr, d.digest, d.sig.clone(), d.contract))
        .collect();
    decl_sigs.sort();
    let mut pend_sigs = pending_sigs.clone();
    pend_sigs.sort();
    let decl_triples: Vec<([u8; 20], [u8; 32], Vec<u8>)> =
        decl_sigs.iter().map(|(a, d, s, _)| (*a, *d, s.clone())).collect();
    assert_eq!(decl_triples, pend_sigs, "steel: sig declarations mismatch");

    // CheckUserPubKey: keccak256(store.cellPubKeys(cell)) == key, at the committed block.
    let store = Address::from(decl.store);
    for (cell, key) in &pending_cells {
        let call = IStoreViews::cellPubKeysCall {
            cell: Address::from(*cell),
        };
        let ret = Contract::new(store, &evm).call_builder(&call).call();
        let stored: &[u8] = ret.as_ref();
        assert_eq!(
            keccak256(&[stored]),
            *key,
            "steel: cellPubKeys mismatch"
        );
    }
    // CheckSig: ecrecover for EOAs, isValidSignature for contract signers.
    for (addr, digest, sig) in &pending_sigs {
        let d = decl_sigs
            .iter()
            .find(|(a, d, s, _)| a == addr && d == digest && s == sig)
            .expect("steel: sig not declared");
        if d.3 {
            let call = IERC1271::isValidSignatureCall {
                hash: B256::from(*digest),
                signature: Bytes::from(sig.clone()),
            };
            let ret = Contract::new(Address::from(*addr), &evm)
                .call_builder(&call)
                .call();
            assert_eq!(ret.0, MAGIC1271, "steel: 1271 check failed");
        } else {
            assert_eq!(
                ecrecover_addr(digest, sig),
                *addr,
                "steel: ecrecover mismatch"
            );
        }
    }

    env::commit_slice(&evm.commitment().abi_encode());
}

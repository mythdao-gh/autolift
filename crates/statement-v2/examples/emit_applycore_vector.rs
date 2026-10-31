//! Emit the guest-side golden vector for the ApplyCore batch format
//! (batchcalls B-6): test/vectors/applycorebatch.hex is consumed by
//! forge's ApplyCoreBatch.t.sol — the Rust-encoded program executes on-chain.
//!
//! Program: [sigCheck(0xbebe…, 0x…1234, 0xaabbcc)] — a bad signature that
//! only a Steel-verified journal may pass, so the forge test asserts the
//! steel/fallback divergence on THESE bytes.

use statement_v2::batchops::{encode, Op};

fn main() {
    let program = encode(&[Op::SigCheck {
        addr: [0xbe; 20],
        hash: {
            let mut h = [0u8; 32];
            h[30] = 0x12;
            h[31] = 0x34;
            h
        },
        sig: &[0xaa, 0xbb, 0xcc],
    }]);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/vectors/applycorebatch.hex");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, format!("0x{}", hex::encode(&program))).unwrap();
    println!("wrote {} bytes to {}", program.len(), path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_roundtrips() {
        let program = encode(&[Op::SigCheck {
            addr: [0xbe; 20],
            hash: { let mut h = [0u8; 32]; h[30] = 0x12; h[31] = 0x34; h },
            sig: &[0xaa, 0xbb, 0xcc],
        }]);
        // Two empty prefix sections (coin, payoutCoin) then the op.
        assert_eq!(program[0], 0);
        assert_eq!(program[1], 0);
        let ops = statement_v2::batchops::decode(&program).unwrap();
        assert_eq!(ops.len(), 1);
    }
}

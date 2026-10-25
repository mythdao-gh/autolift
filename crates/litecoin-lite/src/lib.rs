//! Minimal Litecoin block decoding (guest-safe: no secp256k1/ring).
//!
//! The `litecoin` crate hard-depends on secp256k1-sys, which cannot build for
//! riscv32im-risc0-zkvm-elf. The guest only needs: the block hash (double-SHA256 of
//! the 80-byte header) and every transaction output's (value, script_pubkey) — this
//! module provides exactly that, SegWit-aware, streaming from any `io::Read`.

use std::io::Read;

use statement_v2::sha256;

pub struct ParsedBlock {
    /// Raw SHA256d(header) digest bytes (digest order, matching the legacy guest's
    /// hex::encode(block_hash()) convention).
    pub hash: [u8; 32],
    /// (value in satoshis, script_pubkey) for every output of every transaction.
    pub outputs: Vec<(u64, Vec<u8>)>,
}

fn read_exact<R: Read>(r: &mut R, n: usize) -> Result<Vec<u8>, &'static str> {
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).map_err(|_| "block: truncated")?;
    Ok(buf)
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32, &'static str> {
    Ok(u32::from_le_bytes(read_exact(r, 4)?.try_into().unwrap()))
}

fn read_u64<R: Read>(r: &mut R) -> Result<u64, &'static str> {
    Ok(u64::from_le_bytes(read_exact(r, 8)?.try_into().unwrap()))
}

fn read_varint<R: Read>(r: &mut R) -> Result<u64, &'static str> {
    match read_exact(r, 1)?[0] {
        0xff => read_u64(r),
        0xfe => Ok(read_u32(r)? as u64),
        0xfd => Ok(u16::from_le_bytes(read_exact(r, 2)?.try_into().unwrap()) as u64),
        n => Ok(n as u64),
    }
}

pub fn parse_block<R: Read>(r: &mut R) -> Result<ParsedBlock, &'static str> {
    let header = read_exact(r, 80)?;
    let hash = sha256(&sha256(&header));
    let tx_count = read_varint(r)?;
    let mut outputs = Vec::new();
    for _ in 0..tx_count {
        let _version = read_u32(r)?;
        // SegWit: marker 0x00 + flag 0x01 before the input count.
        let mut segwit = false;
        let mut vin_count = read_varint(r)?;
        if vin_count == 0 {
            if read_exact(r, 1)?[0] != 0x01 {
                return Err("block: bad segwit flag");
            }
            segwit = true;
            vin_count = read_varint(r)?;
        }
        for _ in 0..vin_count {
            read_exact(r, 32)?; // prev txid
            read_u32(r)?; // vout
            let script_len = read_varint(r)?;
            read_exact(r, script_len as usize)?; // scriptSig
            read_u32(r)?; // sequence
        }
        let vout_count = read_varint(r)?;
        for _ in 0..vout_count {
            let value = read_u64(r)?;
            let script_len = read_varint(r)?;
            let script = read_exact(r, script_len as usize)?;
            outputs.push((value, script));
        }
        if segwit {
            for _ in 0..vin_count {
                let item_count = read_varint(r)?;
                for _ in 0..item_count {
                    let item_len = read_varint(r)?;
                    read_exact(r, item_len as usize)?;
                }
            }
        }
        read_u32(r)?; // locktime
    }
    Ok(ParsedBlock { hash, outputs })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Vec<u8> {
        let mut h = vec![0u8; 80];
        h[0] = 0x02; // version
        h[79] = 0xff;
        h
    }

    #[test]
    fn parses_legacy_tx() {
        let mut blk = header();
        blk.push(1); // tx count
        blk.extend(2u32.to_le_bytes()); // tx version
        blk.push(1); // vin count
        blk.extend([0xaa; 32]); // prev txid
        blk.extend(0u32.to_le_bytes()); // vout
        blk.push(0); // scriptSig len
        blk.extend(0xffffffffu32.to_le_bytes()); // sequence
        blk.push(1); // vout count
        blk.extend(5000u64.to_le_bytes()); // value
        blk.push(2); // script len
        blk.extend([0x51, 0x52]); // script
        blk.extend(0u32.to_le_bytes()); // locktime
        let parsed = parse_block(&mut blk.as_slice()).unwrap();
        assert_eq!(parsed.hash, sha256(&sha256(&header())));
        assert_eq!(parsed.outputs, vec![(5000u64, vec![0x51, 0x52])]);
    }

    #[test]
    fn parses_segwit_tx() {
        let mut blk = header();
        blk.push(1); // tx count
        blk.extend(2u32.to_le_bytes()); // tx version
        blk.extend([0x00, 0x01]); // segwit marker+flag
        blk.push(1); // vin count
        blk.extend([0xbb; 32]);
        blk.extend(1u32.to_le_bytes());
        blk.push(0);
        blk.extend(0xffffffffu32.to_le_bytes());
        blk.push(1); // vout count
        blk.extend(42u64.to_le_bytes());
        blk.push(1);
        blk.push(0x6a); // OP_RETURN
        // witness: 1 input, 2 items
        blk.push(2);
        blk.push(3);
        blk.extend([1, 2, 3]);
        blk.push(0);
        blk.extend(0u32.to_le_bytes()); // locktime
        let parsed = parse_block(&mut blk.as_slice()).unwrap();
        assert_eq!(parsed.outputs, vec![(42u64, vec![0x6a])]);
    }

    #[test]
    fn rejects_truncation() {
        assert!(parse_block(&mut &[0u8; 40][..]).is_err());
        let mut blk = header();
        blk.push(1);
        assert!(parse_block(&mut blk.as_slice()).is_err());
    }
}

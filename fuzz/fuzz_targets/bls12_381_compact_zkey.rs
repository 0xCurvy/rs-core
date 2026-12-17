#![no_main]
//! The BLS12-381 compact zkey decoder and encoder (`CVYZKB01`): Zcash point
//! decoding, the square roots in `Fq` and `Fq2`, the coefficient columns and the
//! section table.
//!
//! The first byte picks a mode: a file header and a body, which the target wraps
//! in a stored zstd frame, so mutations land in the body parser; a whole compact
//! file; or a zkey for the encoder. The header carries the BLS12-381 magic in
//! every mode, and its zkey digest is replaced by the one the decoded bytes have,
//! so a mutated body that decodes is accepted. Whatever the decoder accepts must
//! describe as BLS12-381, re-encode to a file that decodes to the same zkey, and
//! decode every query point onto the curve; whatever the encoder accepts must
//! decode back to its input.
use std::io::Cursor;

use curvy_prover::{bls12_381, compact_zkey};
use libfuzzer_sys::fuzz_target;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use sha2::{Digest, Sha256};

// Every seed decodes to well under this; mutated headers must not allocate more.
const LIMIT: u64 = 1 << 20;

fn stored(body: &[u8]) -> Vec<u8> {
    compress_to_vec(body, CompressionLevel::Uncompressed)
}

fn unhex(digest: &str) -> Option<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    if digest.len() != 64 {
        return None;
    }
    for (byte, pair) in bytes.iter_mut().zip(digest.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(bytes)
}

/// Decode `file`, retrying once under the digest the first attempt computed.
fn inflate(mut file: Vec<u8>) -> Option<(Vec<u8>, Vec<u8>)> {
    match compact_zkey::inflate(file.as_slice(), LIMIT) {
        Ok(zkey) => Some((file, zkey)),
        Err(compact_zkey::CompactZkeyError::SourceDigestMismatch { actual, .. }) => {
            file[8..40].copy_from_slice(&unhex(&actual)?);
            let zkey = compact_zkey::inflate(file.as_slice(), LIMIT).ok()?;
            Some((file, zkey))
        }
        Err(_) => None,
    }
}

fn check(file: &[u8], zkey: &[u8]) {
    let header = compact_zkey::describe(file).expect("a decodable file describes");
    assert_eq!(header.curve, "bls12-381");
    assert_eq!(header.zkey_bytes, zkey.len() as u64);
    assert_eq!(header.zkey_sha256[..], Sha256::digest(zkey)[..]);

    if let Ok(again) = compact_zkey::encode(zkey, stored) {
        let decoded =
            compact_zkey::inflate(again.as_slice(), LIMIT).expect("a re-encoded file decodes");
        assert_eq!(decoded, zkey);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            let split = data.len().min(compact_zkey::HEADER_BYTES);
            let mut file = [&data[..split], stored(&data[split..]).as_slice()].concat();
            let magic = file.len().min(8);
            file[..magic].copy_from_slice(&compact_zkey::BLS12_381_MAGIC[..magic]);
            if let Some((file, zkey)) = inflate(file) {
                check(&file, &zkey);
            }
        }
        1 => {
            let mut file = data.to_vec();
            let magic = file.len().min(8);
            file[..magic].copy_from_slice(&compact_zkey::BLS12_381_MAGIC[..magic]);
            let _ = compact_zkey::describe(file.as_slice());
            if file.len() >= compact_zkey::HEADER_BYTES
                && let Some((file, zkey)) = inflate(file)
            {
                check(&file, &zkey);
            }
        }
        _ => {
            if let Ok(file) = compact_zkey::encode(data, stored) {
                let zkey = compact_zkey::inflate(file.as_slice(), data.len() as u64)
                    .expect("an encoded file decodes");
                assert_eq!(zkey, data);
            }
        }
    }
});

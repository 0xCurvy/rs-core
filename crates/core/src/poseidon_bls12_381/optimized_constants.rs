//! Folded constants and sparse matrices for the optimized BLS12-381 Poseidon
//! schedule. Regenerate with:
//! `cargo run --release -p curvy-benchmarks --bin generate_poseidon_optimized -- --field bls12-381`.
//!
//! A shared index validates framing and dimensions for all arities. Each arity
//! checks its four tables against the SHA-256 digests stored beside them before
//! decoding them into the field backend, then caches the decoded parameters. The
//! digests detect corruption; `generate_poseidon_optimized --check` ties the
//! tables to the canonical constants. The tables are compiled into the binary.

use std::sync::{LazyLock, OnceLock};

use ark_ff::{BigInt, PrimeField};
use sha2::{Digest, Sha256};

use super::{Element, Fr, from_ark};

const CONSTANTS: &[u8] =
    include_bytes!("../../testdata/poseidon_bls12_381_constants_optimized.bin");
const FIELD_BYTES: usize = 32;
const DIGEST_BYTES: usize = 32;
const TABLES_PER_ARITY: usize = 4;
const MAX_ARITY: usize = 16;
/// SHA-256 of `testdata/poseidon_bls12_381_constants.json`.
const SOURCE_DIGEST: [u8; 32] = [
    0xdc, 0xd4, 0xd1, 0x0f, 0x0b, 0x03, 0x36, 0x5e, 0x3e, 0xe3, 0x7e, 0x9c, 0x81, 0xb0, 0x01, 0x70,
    0x42, 0xed, 0x8d, 0x16, 0xda, 0x0d, 0x35, 0xea, 0xb8, 0x14, 0x65, 0x0e, 0x5f, 0x9d, 0xad, 0xef,
];

/// Parameters of the optimized schedule for one arity. Matrices are in
/// row-vector coordinates: `out = state . M`.
pub(super) struct Params {
    /// State width = arity + 1.
    pub(super) t: usize,
    /// Number of partial rounds (R_P) for this width.
    pub(super) n_rounds_p: usize,
    /// Folded constants: the initial `t`, three `t`-wide blocks for the leading
    /// full rounds, the transition block, `n_rounds_p` partial-round scalars,
    /// then three `t`-wide blocks for the trailing full rounds.
    pub(super) c: Vec<Element>,
    /// The MDS matrix of the dense full rounds.
    pub(super) m: Vec<Vec<Element>>,
    /// The dense matrix of the transition into the partial rounds.
    pub(super) p: Vec<Vec<Element>>,
    /// `n_rounds_p` sparse partial-round matrices of `2 * t - 1` entries each:
    /// the `t` coefficients of the new first element, then the `t - 1`
    /// coefficients that add the S-box output into the rest of the state.
    pub(super) s: Vec<Element>,
}

/// One arity's validated framing: where its four tables live in `CONSTANTS`
/// and what each must hash to. Borrowing the encoded bytes keeps this index
/// allocation-free.
struct Block {
    t: usize,
    n_rounds_p: usize,
    digests: [&'static [u8]; TABLES_PER_ARITY],
    tables: [&'static [u8]; TABLES_PER_ARITY],
}

/// Table framing for every arity, validated once. Walking the 16 block headers
/// only reads dimensions and slices the payloads, so this stays cheap enough to
/// keep every structural check eager.
static INDEX: LazyLock<[Block; MAX_ARITY]> = LazyLock::new(|| {
    let mut reader = TableReader::new(CONSTANTS);
    assert_eq!(reader.take(4), b"CPOS", "optimized constants magic");
    assert_eq!(reader.u32(), 1, "optimized constants format version");
    assert_eq!(reader.u32() as usize, super::N_ROUNDS_F);
    assert_eq!(
        reader.u32() as usize,
        MAX_ARITY,
        "optimized constants arity count"
    );
    assert_eq!(
        reader.take(DIGEST_BYTES),
        SOURCE_DIGEST,
        "optimized tables were not generated from the committed canonical constants",
    );

    let index = std::array::from_fn::<_, MAX_ARITY, _>(|position| {
        let arity = reader.u32() as usize;
        let t = reader.u32() as usize;
        let n_rounds_p = reader.u32() as usize;
        let lengths = std::array::from_fn::<_, TABLES_PER_ARITY, _>(|_| reader.u32() as usize);
        let digests = std::array::from_fn::<_, TABLES_PER_ARITY, _>(|_| reader.take(DIGEST_BYTES));
        let tables = std::array::from_fn::<_, TABLES_PER_ARITY, _>(|table| {
            reader.take(
                lengths[table]
                    .checked_mul(FIELD_BYTES)
                    .expect("optimized table byte length overflow"),
            )
        });

        // Blocks are addressed by position, so the recorded arity must equal it.
        // The generator emits ascending arities.
        assert_eq!(
            arity,
            position + 1,
            "optimized arities must be ordered 1..={MAX_ARITY}",
        );
        assert_eq!(t, arity + 1);
        assert_eq!(lengths[0], super::N_ROUNDS_F * t + n_rounds_p);
        assert_eq!(lengths[1], t * t);
        assert_eq!(lengths[2], t * t);
        assert_eq!(lengths[3], n_rounds_p * (2 * t - 1));

        Block {
            t,
            n_rounds_p,
            digests,
            tables,
        }
    });
    assert!(
        reader.remaining().is_empty(),
        "trailing optimized table data"
    );
    index
});

/// Per-arity decoded parameters, populated on the first hash at that arity.
static DECODED: [OnceLock<Params>; MAX_ARITY] = [const { OnceLock::new() }; MAX_ARITY];

/// Parameters for the given arity (`1..=16`).
pub(super) fn params(arity: usize) -> &'static Params {
    let index = arity
        .checked_sub(1)
        .filter(|index| *index < MAX_ARITY)
        .unwrap_or_else(|| panic!("no optimized Poseidon parameters for arity {arity}"));
    DECODED[index].get_or_init(|| decode(&INDEX[index]))
}

/// Authenticate and decode one arity's tables. Dimensions were already checked
/// when the block was indexed, so this only has to bind the bytes to their
/// digests before converting them.
fn decode(block: &Block) -> Params {
    let tables = std::array::from_fn::<_, TABLES_PER_ARITY, _>(|table| {
        let encoded = block.tables[table];
        assert_eq!(
            Sha256::digest(encoded).as_slice(),
            block.digests[table],
            "optimized Poseidon table digest mismatch",
        );
        decode_fields(encoded)
    });
    let [c, m_flat, p_flat, s] = tables;

    Params {
        t: block.t,
        n_rounds_p: block.n_rounds_p,
        c,
        m: rows(m_flat, block.t),
        p: rows(p_flat, block.t),
        s,
    }
}

/// Decode canonically: a table value at or above the modulus is a corrupt
/// artifact and is rejected, not reduced.
fn decode_fields(encoded: &[u8]) -> Vec<Element> {
    encoded
        .as_chunks::<FIELD_BYTES>()
        .0
        .iter()
        .map(|value| {
            let mut limbs = [0_u64; FIELD_BYTES / size_of::<u64>()];
            for (limb, encoded_limb) in limbs
                .iter_mut()
                .zip(value.as_chunks::<{ size_of::<u64>() }>().0)
            {
                *limb = u64::from_le_bytes(*encoded_limb);
            }
            from_ark(
                Fr::from_bigint(BigInt::new(limbs))
                    .expect("optimized table value must be canonical"),
            )
        })
        .collect()
}

fn rows(values: Vec<Element>, width: usize) -> Vec<Vec<Element>> {
    values
        .chunks_exact(width)
        .map(<[Element]>::to_vec)
        .collect()
}

struct TableReader<'a> {
    remaining: &'a [u8],
}

impl<'a> TableReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(
            self.take(size_of::<u32>())
                .try_into()
                .expect("u32 table field"),
        )
    }

    fn take(&mut self, length: usize) -> &'a [u8] {
        let (value, remaining) = self
            .remaining
            .split_at_checked(length)
            .expect("truncated optimized Poseidon tables");
        self.remaining = remaining;
        value
    }

    fn remaining(&self) -> &[u8] {
        self.remaining
    }
}

#[cfg(test)]
mod tests {
    use ark_ff::{BigInteger, PrimeField};
    use sha2::{Digest, Sha256};

    use super::{Block, Fr, MAX_ARITY, SOURCE_DIGEST, decode, decode_fields, params};
    use crate::poseidon_bls12_381::{N_ROUNDS_F, constants, into_ark};

    /// Deferred decoding means an arity nobody hashes at never has its table
    /// digests checked. Touch every arity so the committed artifact stays fully
    /// authenticated under `cargo test`.
    #[test]
    fn every_arity_decodes_and_matches_its_digests() {
        for arity in 1..=MAX_ARITY {
            let params = params(arity);
            assert_eq!(params.t, arity + 1);
            assert_eq!(params.c.len(), N_ROUNDS_F * params.t + params.n_rounds_p);
            assert_eq!(params.m.len(), params.t);
            assert_eq!(params.p.len(), params.t);
            assert!(params.m.iter().all(|row| row.len() == params.t));
            assert!(params.p.iter().all(|row| row.len() == params.t));
            assert_eq!(params.s.len(), params.n_rounds_p * (2 * params.t - 1));
            assert_eq!(params.n_rounds_p, constants::params(arity).n_rounds_p);
        }
    }

    #[test]
    fn source_digest_is_the_canonical_constants_digest() {
        assert_eq!(
            Sha256::digest(constants::CONSTANTS_JSON.as_bytes()).as_slice(),
            SOURCE_DIGEST,
        );
    }

    #[test]
    #[should_panic(expected = "optimized Poseidon table digest mismatch")]
    fn a_corrupted_table_is_rejected() {
        let block = &super::INDEX[1];
        let mut corrupted = block.tables[0].to_vec();
        corrupted[0] ^= 1;
        let mut tables = block.tables;
        tables[0] = Box::leak(corrupted.into_boxed_slice());
        decode(&Block {
            t: block.t,
            n_rounds_p: block.n_rounds_p,
            digests: block.digests,
            tables,
        });
    }

    #[test]
    #[should_panic(expected = "optimized table value must be canonical")]
    fn a_value_at_the_modulus_is_rejected() {
        decode_fields(&Fr::MODULUS.to_bytes_le());
    }

    #[test]
    fn the_largest_canonical_value_decodes() {
        let mut bytes = Fr::MODULUS.to_bytes_le();
        // The modulus is odd, so clearing bit 0 gives `modulus - 1`.
        bytes[0] &= !1;
        assert_eq!(into_ark(decode_fields(&bytes)[0]), -Fr::from(1_u64));
    }

    #[test]
    #[should_panic(expected = "no optimized Poseidon parameters for arity 0")]
    fn arity_zero_is_rejected() {
        params(0);
    }

    #[test]
    #[should_panic(expected = "no optimized Poseidon parameters for arity 17")]
    fn arity_above_the_maximum_is_rejected() {
        params(MAX_ARITY + 1);
    }
}

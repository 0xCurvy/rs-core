//! Poseidon hash over the BLS12-381 scalar field `r`, feature `poseidon-bls12-381`.
//!
//! circomlib's construction (`x^5`, `R_F = 8`, the same `R_P` per width as the
//! BN254 [`crate::poseidon`]) with round constants and MDS matrices generated
//! for this field by the Poseidon reference script
//! (`generate_parameters_grain.sage 1 0 255 t 8 R_P r`). It returns what Curvy's
//! BLS12-381 circuits compute (curvy-monorepo `circuits/lib/poseidon` built with
//! `--prime bls12381`) and what `packages/zk-circuits/src/bls12-381/poseidon.ts`
//! computes; `testdata/poseidon_bls12_381_vectors.json` comes from the latter.
//!
//! The direct schedule, in fixed-width Montgomery arithmetic modulo `r`: field
//! operations and state access follow a fixed schedule for each arity, and the
//! state buffers are erased, as in the BN254 module's direct schedule.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::LazyLock;

use ark_ed_on_bls12_381::Fq;
use ark_ff::BigInt;
use crypto_bigint::{U256, const_monty_params, modular::ConstMontyForm};
use serde::Deserialize;
use zeroize::Zeroizing;

/// The BLS12-381 scalar field (Jubjub's base field).
pub type Fr = Fq;

const_monty_params!(
    Modulus,
    U256,
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
);

type Element = ConstMontyForm<Modulus, { U256::LIMBS }>;

/// Number of full rounds (R_F) - split half before / half after the partial rounds.
const N_ROUNDS_F: usize = 8;

const CONSTANTS_JSON: &str = include_str!("../testdata/poseidon_bls12_381_constants.json");

#[derive(Deserialize)]
struct RawArity {
    t: usize,
    #[serde(rename = "nRoundsP")]
    n_rounds_p: usize,
    #[serde(rename = "C")]
    c: Vec<String>,
    #[serde(rename = "M")]
    m: Vec<Vec<String>>,
}

#[derive(Deserialize)]
struct RawFile {
    field: String,
    arities: BTreeMap<String, RawArity>,
}

struct Params {
    t: usize,
    n_rounds_p: usize,
    c: Vec<Element>,
    m: Vec<Vec<Element>>,
}

/// Both representations use Montgomery radix `2^256`, including wasm32.
/// Copying the residue avoids value-dependent canonicalization in arkworks.
fn from_ark(value: Fr) -> Element {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    for (chunk, limb) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(value.0.0) {
        *chunk = limb.to_le_bytes();
    }
    Element::from_montgomery(U256::from_le_slice(&bytes[..]))
}

fn into_ark(value: Element) -> Fr {
    let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(value.as_montgomery().to_le_bytes().into());
    let mut limbs = Zeroizing::new([0_u64; 4]);
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    // Element maintains a reduced Montgomery residue with the same modulus/radix.
    Fr::new_unchecked(BigInt::new(*limbs))
}

/// Public constants only: parsed once, variable time.
fn constant(s: &str) -> Element {
    from_ark(Fr::from_str(s).expect("Poseidon BLS12-381 constants must be field decimals"))
}

static PARAMS: LazyLock<BTreeMap<usize, Params>> = LazyLock::new(|| {
    let raw: RawFile =
        serde_json::from_str(CONSTANTS_JSON).expect("poseidon_bls12_381_constants.json must parse");
    assert_eq!(
        raw.field, "52435875175126190479447740508185965837690552500527637822603658699938581184513",
        "poseidon_bls12_381_constants.json must be for the BLS12-381 scalar field",
    );
    raw.arities
        .into_iter()
        .map(|(arity_str, a)| {
            let arity: usize = arity_str.parse().expect("arity key must be an integer");
            assert_eq!(a.t, arity + 1, "arity {arity}: t must be arity + 1");
            assert_eq!(
                a.c.len(),
                (N_ROUNDS_F + a.n_rounds_p) * a.t,
                "arity {arity}: unexpected C length",
            );
            assert_eq!(a.m.len(), a.t, "arity {arity}: M must be t x t");
            let c = a.c.iter().map(|s| constant(s)).collect();
            let m =
                a.m.iter()
                    .map(|row| {
                        assert_eq!(row.len(), a.t, "arity {arity}: M row must have t entries");
                        row.iter().map(|s| constant(s)).collect()
                    })
                    .collect();
            (
                arity,
                Params {
                    t: a.t,
                    n_rounds_p: a.n_rounds_p,
                    c,
                    m,
                },
            )
        })
        .collect()
});

/// `v^5` S-box.
#[inline]
fn pow5(v: Element) -> Element {
    let v2 = v * v;
    v * v2 * v2
}

/// `out = M . state` over the field.
#[inline]
fn mix_into(state: &[Element], m: &[Vec<Element>], out: &mut [Element]) {
    for (x, output) in out.iter_mut().enumerate() {
        let row = &m[x];
        let mut acc = Element::ZERO;
        for (y, &s) in state.iter().enumerate() {
            acc += row[y] * s;
        }
        *output = acc;
    }
}

/// Poseidon hash of `1..=16` BLS12-381 scalar-field elements. Input order is
/// significant. Field operations and state access follow a fixed schedule for
/// each arity.
///
/// Panics on `0` or `> 16` inputs, like [`crate::poseidon::poseidon`].
pub fn poseidon(inputs: &[Fr]) -> Fr {
    let arity = inputs.len();
    assert!(arity >= 1, "poseidon: at least 1 input required");
    assert!(
        arity <= 16,
        "poseidon: at most 16 inputs supported, got {arity}"
    );
    let p = &PARAMS[&arity];
    let t = p.t; // == arity + 1

    let mut state_storage = Zeroizing::new([Element::ZERO; 17]);
    let mut mixed_storage = Zeroizing::new([Element::ZERO; 17]);
    for (state, input) in state_storage[1..t].iter_mut().zip(inputs) {
        *state = from_ark(*input);
    }
    let mut state = &mut state_storage[..t];
    let mut mixed = &mut mixed_storage[..t];

    for x in 0..(N_ROUNDS_F + p.n_rounds_p) {
        // Full rounds: the first and last N_ROUNDS_F/2; partial rounds in between.
        let is_full = x < N_ROUNDS_F / 2 || x >= N_ROUNDS_F / 2 + p.n_rounds_p;
        let base = x * t;
        for (y, sy) in state.iter_mut().enumerate() {
            *sy += p.c[base + y];
            if is_full || y == 0 {
                *sy = pow5(*sy);
            }
        }
        mix_into(state, &p.m, mixed);
        std::mem::swap(&mut state, &mut mixed);
    }

    into_ark(state[0])
}

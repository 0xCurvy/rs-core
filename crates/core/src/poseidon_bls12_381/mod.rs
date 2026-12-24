//! Poseidon hash over the BLS12-381 scalar field `r`, feature `poseidon-bls12-381`.
//!
//! circomlib's construction (`x^5`, `R_F = 8`, the same `R_P` per width as the
//! BN254 [`crate::poseidon`](mod@crate::poseidon)) with round constants and MDS matrices generated
//! for this field by the Poseidon reference script
//! (`generate_parameters_grain.sage 1 0 255 t 8 R_P r`). It returns what Curvy's
//! BLS12-381 circuits compute (curvy-monorepo `circuits/lib/poseidon` built with
//! `--prime bls12381`) and what `packages/zk-circuits/src/bls12-381/poseidon.ts`
//! computes; `testdata/poseidon_bls12_381_vectors.json` comes from the latter.
//!
//! The default `poseidon-optimized` feature uses algebraically folded constants
//! and sparse partial-round matrices. Disabling default features selects the
//! direct schedule; both use identical state initialization and parameters and
//! produce bit-for-bit identical outputs. Both run in fixed-width Montgomery
//! arithmetic modulo `r`: field operations and state access follow a fixed
//! schedule for each arity, and the state buffers are erased.

#[cfg(any(not(feature = "poseidon-optimized"), test))]
mod constants;
#[cfg(feature = "poseidon-optimized")]
mod optimized_constants;

use ark_ed_on_bls12_381::Fq;
use ark_ff::{AdditiveGroup, BigInt};
use crypto_bigint::{U256, const_monty_params, modular::ConstMontyForm};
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

/// `v^5` S-box.
#[inline]
fn pow5(v: Element) -> Element {
    let v2 = v * v;
    v * v2 * v2
}

/// `out = M . state` over the field.
#[cfg(any(not(feature = "poseidon-optimized"), test))]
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
    poseidon_tagged(Fr::ZERO, inputs)
}

/// [`poseidon`] with `tag` as the first element of the initial state, which
/// [`poseidon`] sets to 0. Hashes with different tags are different functions.
pub fn poseidon_tagged(tag: Fr, inputs: &[Fr]) -> Fr {
    let arity = inputs.len();
    assert!(arity >= 1, "poseidon: at least 1 input required");
    assert!(
        arity <= 16,
        "poseidon: at most 16 inputs supported, got {arity}"
    );

    #[cfg(feature = "poseidon-optimized")]
    return poseidon_optimized(tag, inputs, optimized_constants::params(arity));
    #[cfg(not(feature = "poseidon-optimized"))]
    poseidon_reference(tag, inputs, constants::params(arity))
}

/// The direct schedule: the canonical `C` and `M` applied round by round.
#[cfg(any(not(feature = "poseidon-optimized"), test))]
fn poseidon_reference(tag: Fr, inputs: &[Fr], p: &constants::Params) -> Fr {
    let t = p.t; // == arity + 1
    let n_rounds_p = p.n_rounds_p;

    let mut state_storage = Zeroizing::new([Element::ZERO; 17]);
    let mut mixed_storage = Zeroizing::new([Element::ZERO; 17]);
    state_storage[0] = from_ark(tag);
    for (state, input) in state_storage[1..t].iter_mut().zip(inputs) {
        *state = from_ark(*input);
    }
    let mut state = &mut state_storage[..t];
    let mut mixed = &mut mixed_storage[..t];

    for x in 0..(N_ROUNDS_F + n_rounds_p) {
        // Full rounds: the first and last N_ROUNDS_F/2; partial rounds in between.
        let is_full = x < N_ROUNDS_F / 2 || x >= N_ROUNDS_F / 2 + n_rounds_p;
        let base = x * t; // state.len() == t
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

/// The optimized schedule: folded constants, a dense transition matrix, and one
/// sparse matrix per partial round.
#[cfg(feature = "poseidon-optimized")]
fn poseidon_optimized(tag: Fr, inputs: &[Fr], p: &optimized_constants::Params) -> Fr {
    let t = p.t;
    let mut state_storage = Zeroizing::new([Element::ZERO; 17]);
    let mut mixed_storage = Zeroizing::new([Element::ZERO; 17]);
    state_storage[0] = from_ark(tag);
    for (state, input) in state_storage[1..t].iter_mut().zip(inputs) {
        *state = from_ark(*input);
    }
    let mut state = &mut state_storage[..t];
    let mut mixed = &mut mixed_storage[..t];

    for (value, constant) in state.iter_mut().zip(&p.c[..t]) {
        *value += *constant;
    }

    // Three leading full rounds retain the ordinary dense MDS matrix.
    for round in 0..N_ROUNDS_F / 2 - 1 {
        state.iter_mut().for_each(|value| *value = pow5(*value));
        for (index, value) in state.iter_mut().enumerate() {
            *value += p.c[(round + 1) * t + index];
        }
        mix_row_vector_into(state, &p.m, mixed);
        std::mem::swap(&mut state, &mut mixed);
    }

    // The fourth full round transitions to the factored partial-round basis.
    state.iter_mut().for_each(|value| *value = pow5(*value));
    for (index, value) in state.iter_mut().enumerate() {
        *value += p.c[(N_ROUNDS_F / 2) * t + index];
    }
    mix_row_vector_into(state, &p.p, mixed);
    std::mem::swap(&mut state, &mut mixed);

    let partial_constants = (N_ROUNDS_F / 2 + 1) * t;
    for round in 0..p.n_rounds_p {
        state[0] = pow5(state[0]) + p.c[partial_constants + round];
        let nonlinear = state[0];
        let sparse = &p.s[round * (2 * t - 1)..(round + 1) * (2 * t - 1)];
        let new_first = state
            .iter()
            .zip(&sparse[..t])
            .fold(Element::ZERO, |sum, (&value, &coefficient)| {
                sum + value * coefficient
            });
        for index in 1..t {
            state[index] += nonlinear * sparse[t + index - 1];
        }
        state[0] = new_first;
    }

    let trailing_constants = partial_constants + p.n_rounds_p;
    for round in 0..N_ROUNDS_F / 2 - 1 {
        state.iter_mut().for_each(|value| *value = pow5(*value));
        for (index, value) in state.iter_mut().enumerate() {
            *value += p.c[trailing_constants + round * t + index];
        }
        mix_row_vector_into(state, &p.m, mixed);
        std::mem::swap(&mut state, &mut mixed);
    }

    state.iter_mut().for_each(|value| *value = pow5(*value));
    mix_row_vector_into(state, &p.m, mixed);
    into_ark(mixed[0])
}

/// The generated matrices use row-vector coordinates: `out = state . M`.
#[cfg(feature = "poseidon-optimized")]
#[inline]
fn mix_row_vector_into(state: &[Element], matrix: &[Vec<Element>], out: &mut [Element]) {
    for (column, output) in out.iter_mut().enumerate() {
        *output = state
            .iter()
            .enumerate()
            .fold(Element::ZERO, |sum, (row, &value)| {
                sum + value * matrix[row][column]
            });
    }
}

#[cfg(test)]
mod tests;

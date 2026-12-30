//! The committed test key of each curve.

use ark_ff::PrimeField;

use crate::CircomCurve;

pub(crate) trait TestCurve: CircomCurve {
    /// A small snarkjs key.
    const ZKEY: &'static [u8];
    const CONSTRAINTS: usize;
    const PUBLIC_INPUTS: usize;
    /// A full assignment that satisfies the key's circuit.
    #[cfg(feature = "sparrow")]
    fn assignment() -> Vec<Self::ScalarField>;
}

#[cfg(feature = "bn254")]
impl TestCurve for ark_bn254::Bn254 {
    const ZKEY: &'static [u8] = include_bytes!("../testdata/multiplier.zkey");
    const CONSTRAINTS: usize = 1;
    const PUBLIC_INPUTS: usize = 1;

    #[cfg(feature = "sparrow")]
    fn assignment() -> Vec<ark_bn254::Fr> {
        [1_u64, 33, 3, 11].map(ark_bn254::Fr::from).to_vec()
    }
}

#[cfg(feature = "bls12-381")]
impl TestCurve for ark_bls12_381::Bls12_381 {
    const ZKEY: &'static [u8] = include_bytes!("../testdata/bls12-381/fixture.zkey");
    const CONSTRAINTS: usize = 9;
    const PUBLIC_INPUTS: usize = 3;

    #[cfg(feature = "sparrow")]
    fn assignment() -> Vec<ark_bls12_381::Fr> {
        crate::wtns::read_wtns_for(include_bytes!("../testdata/bls12-381/fixture.wtns"))
            .expect("fixture witness")
    }
}

/// Offset of the first key point in the Groth header: `alpha_g1`, then
/// `beta_g1`, `beta_g2`, `gamma_g2`, `delta_g1` and `delta_g2`.
pub(crate) fn header_points<E: CircomCurve>() -> usize {
    // n8q, q, n8r, r, n_vars, n_public and domain_size.
    4 + E::FQ_BYTES + 4 + <E::ScalarField as PrimeField>::MODULUS_BIT_SIZE.div_ceil(8) as usize + 12
}

/// Offset of `domain_size` in the Groth header.
pub(crate) fn domain_size_offset<E: CircomCurve>() -> usize {
    header_points::<E>() - 4
}

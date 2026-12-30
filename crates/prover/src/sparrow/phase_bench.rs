//! Identical native/WASM kernels used to locate the platform performance gap.

#[cfg(feature = "bn254")]
use ark_bn254::{Fr, G1Affine, G2Affine};
#[cfg(feature = "bn254")]
use ark_ec::{AffineRepr, CurveGroup};
use ark_ec::{
    CurveConfig,
    short_weierstrass::{Affine, Projective},
};
use ark_ff::{BigInt, FftField, PrimeField};
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use sha2::{Digest, Sha256};

use super::accumulate_affine_windows;
#[cfg(feature = "bn254")]
use super::{G1Windows, G2Windows};
use crate::msm::{WindowBuckets, reduce_affine_windows};

pub fn sha256(bytes: usize, rounds: usize) -> Result<u32, &'static str> {
    if bytes == 0 || bytes > 512 * 1024 * 1024 || rounds == 0 || rounds > 64 {
        return Err("invalid SHA benchmark dimensions");
    }
    let mut input = vec![0x5a_u8; bytes];
    let mut fingerprint = 0_u32;
    for round in 0..rounds {
        let digest = Sha256::digest(&input);
        fingerprint ^= u32::from_le_bytes(digest[..4].try_into().expect("SHA-256 word"));
        input[round % bytes] ^= digest[round % digest.len()];
    }
    Ok(fingerprint)
}

#[cfg(feature = "bn254")]
#[deprecated(note = "BN254 is removed in a future release")]
pub fn field_multiplication(iterations: usize) -> Result<u32, &'static str> {
    field_multiplication_over::<Fr>(iterations)
}

#[cfg(feature = "bn254")]
#[deprecated(note = "BN254 is removed in a future release")]
pub fn fft(log_size: u32, rounds: usize) -> Result<u32, &'static str> {
    fft_over::<Fr>(log_size, rounds)
}

#[cfg(feature = "bn254")]
#[deprecated(note = "BN254 is removed in a future release")]
pub fn g1_msm(log_size: u32, width: usize) -> Result<u32, &'static str> {
    let result = synthetic_msm::<G1Windows>(G1Affine::generator(), log_size, width)?;
    Ok(result.into_affine().x.into_bigint().0[0] as u32)
}

#[cfg(feature = "bn254")]
#[deprecated(note = "BN254 is removed in a future release")]
pub fn g2_msm(log_size: u32, width: usize) -> Result<u32, &'static str> {
    let result = synthetic_msm::<G2Windows>(G2Affine::generator(), log_size, width)?;
    Ok(result.into_affine().x.c0.into_bigint().0[0] as u32)
}

/// Multiplications, squarings and additions over the scalar field `F`.
fn field_multiplication_over<F: PrimeField<BigInt = BigInt<4>>>(
    iterations: usize,
) -> Result<u32, &'static str> {
    if iterations == 0 || iterations > 100_000_000 {
        return Err("invalid field benchmark iteration count");
    }
    let mut left = F::from(0x9e37_79b9_u64);
    let mut right = F::from(0x85eb_ca6b_u64);
    for index in 0..iterations {
        left *= right;
        left += F::from((index as u64).wrapping_mul(0x1000_0001));
        right.square_in_place();
        right += F::from(0xc2b2_ae35_u64);
    }
    Ok(left.into_bigint().0[0] as u32)
}

/// Forward and inverse transforms of `2^log_size` elements of `F`.
fn fft_over<F: PrimeField<BigInt = BigInt<4>> + FftField>(
    log_size: u32,
    rounds: usize,
) -> Result<u32, &'static str> {
    if !(10..=24).contains(&log_size) || rounds == 0 || rounds > 16 {
        return Err("invalid FFT benchmark dimensions");
    }
    let size = 1_usize << log_size;
    let domain = GeneralEvaluationDomain::<F>::new(size).ok_or("unsupported FFT size")?;
    let mut values = (0..size)
        .map(|index| F::from((index as u64).wrapping_mul(0x9e37_79b9)))
        .collect::<Vec<_>>();
    for _ in 0..rounds {
        domain.fft_in_place(&mut values);
        domain.ifft_in_place(&mut values);
    }
    Ok(values[size / 3].into_bigint().0[0] as u32)
}

/// The kernels over BLS12-381 (feature `bls12-381`), as the functions of this
/// module for BN254.
#[cfg(feature = "bls12-381")]
pub mod bls12_381 {
    use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::PrimeField;

    use super::{fft_over, field_multiplication_over, synthetic_msm};
    use crate::CircomCurve;

    type G1Windows = <Bls12_381 as CircomCurve>::SparrowG1;
    type G2Windows = <Bls12_381 as CircomCurve>::SparrowG2;

    pub fn field_multiplication(iterations: usize) -> Result<u32, &'static str> {
        field_multiplication_over::<Fr>(iterations)
    }

    pub fn fft(log_size: u32, rounds: usize) -> Result<u32, &'static str> {
        fft_over::<Fr>(log_size, rounds)
    }

    pub fn g1_msm(log_size: u32, width: usize) -> Result<u32, &'static str> {
        let result = synthetic_msm::<G1Windows>(G1Affine::generator(), log_size, width)?;
        Ok(result.into_affine().x.into_bigint().0[0] as u32)
    }

    pub fn g2_msm(log_size: u32, width: usize) -> Result<u32, &'static str> {
        let result = synthetic_msm::<G2Windows>(G2Affine::generator(), log_size, width)?;
        Ok(result.into_affine().x.c0.into_bigint().0[0] as u32)
    }
}

/// Time SPARROW's production query kernel (batch-affine buckets, the same
/// per-window scheduling and reduction; the SIMD kernel's under
/// `wasm-simd-msm`) on one chunk of synthetic pairs. Every base is the
/// generator, so this measures arithmetic, not point decoding.
fn synthetic_msm<W: WindowBuckets>(
    base: Affine<W::Curve>,
    log_size: u32,
    width: usize,
) -> Result<Projective<W::Curve>, &'static str> {
    type Scalar<W> = <<W as WindowBuckets>::Curve as CurveConfig>::ScalarField;
    if !(10..=22).contains(&log_size) || !(4..=16).contains(&width) {
        return Err("invalid MSM benchmark dimensions");
    }
    let count = 1_usize << log_size;
    let base = W::base(&base);
    let pairs = (0..count)
        .map(|index| {
            let scalar = Scalar::<W>::from(
                (index as u64)
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    .wrapping_add(1),
            );
            (base, scalar.into_bigint())
        })
        .collect::<Vec<_>>();
    let windows = (Scalar::<W>::MODULUS_BIT_SIZE as usize).div_ceil(width);
    let mut buckets = (0..windows)
        .map(|_| W::try_new(width).ok_or("cannot allocate MSM buckets"))
        .collect::<Result<Vec<_>, _>>()?;
    accumulate_affine_windows(&mut buckets, &pairs, width);
    Ok(reduce_affine_windows(&buckets, width))
}

#[cfg(test)]
mod tests {
    use ark_bn254::{G1Projective, G2Projective};
    use ark_ec::PrimeGroup;

    use super::*;

    // Every base is the generator, so the MSM is `(sum of scalars) * G`.
    fn expected_scalar<F: PrimeField>(log_size: u32) -> F {
        (0..1_u64 << log_size)
            .map(|index| F::from(index.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1)))
            .sum()
    }

    #[test]
    fn synthetic_msm_runs_the_production_kernel_correctly() {
        for width in [4, 8, 13] {
            assert_eq!(
                synthetic_msm::<G1Windows>(G1Affine::generator(), 10, width).unwrap(),
                G1Projective::generator() * expected_scalar::<Fr>(10)
            );
            assert_eq!(
                synthetic_msm::<G2Windows>(G2Affine::generator(), 10, width).unwrap(),
                G2Projective::generator() * expected_scalar::<Fr>(10)
            );
        }
    }

    #[cfg(feature = "bls12-381")]
    #[test]
    fn bls12_381_kernels_run_the_production_kernel_correctly() {
        use ark_bls12_381::{Bls12_381, Fr, G1Projective, G2Projective};

        use crate::CircomCurve;

        for width in [4, 8, 13] {
            assert_eq!(
                synthetic_msm::<<Bls12_381 as CircomCurve>::SparrowG1>(
                    ark_bls12_381::G1Affine::generator(),
                    10,
                    width
                )
                .unwrap(),
                G1Projective::generator() * expected_scalar::<Fr>(10)
            );
            assert_eq!(
                synthetic_msm::<<Bls12_381 as CircomCurve>::SparrowG2>(
                    ark_bls12_381::G2Affine::generator(),
                    10,
                    width
                )
                .unwrap(),
                G2Projective::generator() * expected_scalar::<Fr>(10)
            );
        }
        assert!(super::bls12_381::g1_msm(10, 8).is_ok() && super::bls12_381::g2_msm(10, 8).is_ok());
        assert!(super::bls12_381::fft(10, 1).is_ok());
        assert!(super::bls12_381::field_multiplication(1000).is_ok());
        assert!(super::bls12_381::fft(9, 1).is_err());
    }
}

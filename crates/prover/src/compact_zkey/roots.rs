//! Square roots for point decompression, on arkworks' `Fq` and `Fq2` arithmetic,
//! for BN254 and BLS12-381.
//!
//! Recovering `y` from `x` is the whole cost of loading a compact zkey, and
//! arkworks computes these roots generically. Two things both curves share make
//! them cheaper here, without a second field implementation - every operation
//! below is arkworks' own multiplication and squaring:
//!
//! - `p = 3 mod 4`, so a root in `Fq` is one exponentiation by the fixed
//!   exponent `(p - 3) / 4`. arkworks uses square-and-multiply; a sliding window
//!   over the fixed exponent needs the same squarings and about half the
//!   multiplications (for BN254's 252-bit exponent, 56 against 108).
//! - `Fq2 = Fq[u] / (u^2 + 1)`. arkworks' complex method takes three
//!   exponentiations - the root of the norm, a Legendre symbol and a second
//!   root - plus an inversion. One power `t^((p-3)/4)` yields both `sqrt(t)`
//!   and `1/sqrt(t)` when `t` is a square, and the root of the other candidate
//!   when it is not, so two exponentiations and no inversion suffice.
//!
//! These are variable time. They only ever see public proving-key coordinates.

use std::sync::LazyLock;

use ark_ff::{AdditiveGroup, BigInteger, Field, Fp2, Fp2Config, PrimeField, Zero};

/// A base field with `p = 3 mod 4` whose roots this module computes.
pub(super) trait RootField: PrimeField {
    /// The sliding-window program for `(p - 3) / 4`.
    fn schedule() -> &'static Schedule;
    /// `1/2`.
    fn half() -> Self;
    /// The internal Montgomery limbs, little-endian, which is what snarkjs
    /// stores (the inverse of the zkey parser's base-field decoding).
    fn montgomery_le(&self, output: &mut [u8]);
}

fn write_limbs<const N: usize>(output: &mut [u8], limbs: ark_ff::BigInt<N>) {
    for (bytes, limb) in output.as_chunks_mut::<8>().0.iter_mut().zip(limbs.0) {
        bytes.copy_from_slice(&limb.to_le_bytes());
    }
}

#[cfg(feature = "bn254")]
static BN254_SCHEDULE: LazyLock<Schedule> = LazyLock::new(schedule::<ark_bn254::Fq>);
#[cfg(feature = "bn254")]
static BN254_HALF: LazyLock<ark_bn254::Fq> = LazyLock::new(half::<ark_bn254::Fq>);

#[cfg(feature = "bn254")]
impl RootField for ark_bn254::Fq {
    fn schedule() -> &'static Schedule {
        &BN254_SCHEDULE
    }

    fn half() -> Self {
        *BN254_HALF
    }

    fn montgomery_le(&self, output: &mut [u8]) {
        write_limbs(output, self.0);
    }
}

#[cfg(feature = "bls12-381")]
static BLS12_381_SCHEDULE: LazyLock<Schedule> = LazyLock::new(schedule::<ark_bls12_381::Fq>);
#[cfg(feature = "bls12-381")]
static BLS12_381_HALF: LazyLock<ark_bls12_381::Fq> = LazyLock::new(half::<ark_bls12_381::Fq>);

#[cfg(feature = "bls12-381")]
impl RootField for ark_bls12_381::Fq {
    fn schedule() -> &'static Schedule {
        &BLS12_381_SCHEDULE
    }

    fn half() -> Self {
        *BLS12_381_HALF
    }

    fn montgomery_le(&self, output: &mut [u8]) {
        write_limbs(output, self.0);
    }
}

fn half<F: Field>() -> F {
    F::from(2_u64).inverse().expect("2 is invertible")
}

/// Window width of the exponentiation. 4 and 5 differ by two multiplications.
const WINDOW: usize = 4;

/// `(p - 3) / 4` as a left-to-right sliding-window program: square `squarings`
/// times, then multiply by `base^(2 * power + 1)`; finish with `trailing`
/// squarings.
pub(super) struct Schedule {
    steps: Vec<(u32, usize)>,
    trailing: u32,
}

fn schedule<F: PrimeField>() -> Schedule {
    // p = 3 mod 4, so (p - 3) / 4 is p >> 2.
    debug_assert_eq!(F::MODULUS.as_ref()[0] & 3, 3);
    let mut exponent = F::MODULUS;
    exponent.div2();
    exponent.div2();
    let bits = exponent.to_bits_be();
    let bits = &bits[bits.iter().position(|bit| *bit).expect("non-zero exponent")..];

    let mut steps = Vec::new();
    let mut squarings = 0_u32;
    let mut index = 0;
    while index < bits.len() {
        if !bits[index] {
            squarings += 1;
            index += 1;
            continue;
        }
        // The longest window from here that ends in a one, so its value is odd.
        let mut end = (index + WINDOW).min(bits.len());
        while !bits[end - 1] {
            end -= 1;
        }
        let value = bits[index..end]
            .iter()
            .fold(0_usize, |value, bit| (value << 1) | usize::from(*bit));
        squarings += (end - index) as u32;
        steps.push((squarings, value >> 1));
        squarings = 0;
        index = end;
    }
    Schedule {
        steps,
        trailing: squarings,
    }
}

/// `a^((p - 3) / 4)`.
fn pow_p_minus_3_over_4<F: RootField>(a: F) -> F {
    let mut odd_powers = [a; 1 << (WINDOW - 1)];
    let square = a.square();
    for index in 1..odd_powers.len() {
        odd_powers[index] = odd_powers[index - 1] * square;
    }
    let schedule = F::schedule();
    let (_, first) = schedule.steps[0];
    // The leading window's squarings would only square one.
    let mut result = odd_powers[first];
    for &(squarings, power) in &schedule.steps[1..] {
        for _ in 0..squarings {
            result.square_in_place();
        }
        result *= odd_powers[power];
    }
    for _ in 0..schedule.trailing {
        result.square_in_place();
    }
    result
}

/// The square root `Fq::sqrt` returns, `a^((p + 1) / 4)`, or `None` for a
/// non-residue.
pub(super) fn sqrt_fq<F: RootField>(a: F) -> Option<F> {
    let root = a * pow_p_minus_3_over_4(a);
    (root.square() == a).then_some(root)
}

/// A square root of `a` in `Fq2 = Fq[u] / (u^2 + 1)`, or `None` when there is
/// none. It may be the negation of the one `Fq2::sqrt` returns; callers choose
/// the sign.
pub(super) fn sqrt_fq2<P: Fp2Config<Fp: RootField>>(a: Fp2<P>) -> Option<Fp2<P>> {
    debug_assert_eq!(P::NONRESIDUE, -P::Fp::ONE);
    let half = P::Fp::half();
    if a.c1.is_zero() {
        // A root of a base-field element is c0 + 0u or 0 + c1 u; u^2 = -1.
        return match sqrt_fq(a.c0) {
            Some(root) => Some(Fp2::new(root, P::Fp::ZERO)),
            None => sqrt_fq(-a.c0).map(|root| Fp2::new(P::Fp::ZERO, root)),
        };
    }
    // x = x0 + x1 u squares to a when x0^2 = (a0 + s) / 2 for s = sqrt(N(a)),
    // or (a0 - s) / 2 - exactly one of the two is a square, since their product
    // is -a1^2 / 4 - and x1 = a1 / (2 x0).
    let norm = a.c0.square() + a.c1.square();
    let s = sqrt_fq(norm)?;
    let t = (a.c0 + s) * half;
    // t is never zero here: that would need a1 = 0.
    let r = pow_p_minus_3_over_4(t);
    let tr = t * r;
    let root = if tr.square() == t {
        // r^2 = 1/t: x0 = t r and 1/x0 = r.
        Fp2::new(tr, a.c1 * r * half)
    } else {
        // r^2 = -1/t: the other candidate is -a1^2 / 4t, whose root is a1 r / 2,
        // and x1 = a1 / (2 x0) = 1/r = -t r.
        Fp2::new(a.c1 * r * half, -tr)
    };
    (root.square() == a).then_some(root)
}

#[cfg(all(test, feature = "bn254"))]
mod tests {
    use super::*;
    use ark_bn254::{Fq, Fq2};
    use ark_std::UniformRand;

    #[test]
    fn the_window_program_is_the_exponent() {
        let mut rng = ark_std::test_rng();
        let mut exponent = Fq::MODULUS;
        exponent.div2();
        exponent.div2();
        for _ in 0..200 {
            let a = Fq::rand(&mut rng);
            assert_eq!(pow_p_minus_3_over_4(a), a.pow(exponent));
        }
    }

    #[test]
    fn fq_roots_are_arkworks_roots() {
        let mut rng = ark_std::test_rng();
        let mut residues = 0;
        for _ in 0..2_000 {
            let a = Fq::rand(&mut rng);
            let root = sqrt_fq(a);
            assert_eq!(root, a.sqrt());
            residues += usize::from(root.is_some());
        }
        // Half of all elements are squares; both branches must be exercised.
        assert!((800..1_200).contains(&residues), "{residues}");
        assert_eq!(sqrt_fq(Fq::ZERO), Some(Fq::ZERO));
    }

    #[test]
    fn fq2_roots_exist_exactly_when_arkworks_finds_one() {
        let mut rng = ark_std::test_rng();
        let mut checked = 0;
        let mut cases = vec![Fq2::ZERO, Fq2::ONE, -Fq2::ONE];
        for _ in 0..2_000 {
            cases.push(Fq2::rand(&mut rng));
        }
        for _ in 0..200 {
            // c1 = 0 and c0 = 0 take their own branches.
            cases.push(Fq2::new(Fq::rand(&mut rng), Fq::ZERO));
            cases.push(Fq2::new(Fq::ZERO, Fq::rand(&mut rng)));
        }
        for a in cases {
            let root = sqrt_fq2(a);
            assert_eq!(root.is_some(), a.sqrt().is_some(), "{a}");
            if let Some(root) = root {
                assert_eq!(root.square(), a);
                checked += 1;
            }
        }
        assert!(checked > 1_000, "{checked}");
    }
}

#[cfg(all(test, feature = "bls12-381"))]
mod bls12_381_tests {
    use super::*;
    use ark_bls12_381::{Fq, Fq2};
    use ark_std::UniformRand;

    #[test]
    fn bls12_381_roots_are_arkworks_roots() {
        let mut rng = ark_std::test_rng();
        let mut exponent = Fq::MODULUS;
        exponent.div2();
        exponent.div2();
        let mut residues = 0;
        for _ in 0..1_000 {
            let a = Fq::rand(&mut rng);
            assert_eq!(pow_p_minus_3_over_4(a), a.pow(exponent));
            let root = sqrt_fq(a);
            assert_eq!(root, a.sqrt());
            residues += usize::from(root.is_some());
        }
        assert!((400..600).contains(&residues), "{residues}");

        let mut cases = vec![Fq2::ZERO, Fq2::ONE, -Fq2::ONE];
        for _ in 0..1_000 {
            cases.push(Fq2::rand(&mut rng));
            cases.push(Fq2::new(Fq::rand(&mut rng), Fq::ZERO));
            cases.push(Fq2::new(Fq::ZERO, Fq::rand(&mut rng)));
        }
        for a in cases {
            let root = sqrt_fq2(a);
            assert_eq!(root.is_some(), a.sqrt().is_some(), "{a}");
            if let Some(root) = root {
                assert_eq!(root.square(), a);
            }
        }
    }
}

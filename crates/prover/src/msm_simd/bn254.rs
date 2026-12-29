//! BN254 Fq in nine 29-bit limbs (the representation documented in `u29`):
//! limb constants for p = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47,
//! derived and checked by `scripts/gen_simd_u29.py`, and the conversions to
//! arkworks.

use ark_bn254::{Fq, Fq2};
use ark_ff::BigInt;

use crate::msm_simd::fq2::Fq2Simd;
pub use crate::msm_simd::gen_u29::{mont_mul, mont_sqr};
pub use crate::msm_simd::u29::{MASK, W};
use crate::msm_simd::u29::{Prime29, U29, limbs_from_u64, limbs_to_u64};

/// p in 29-bit limbs.
pub const P: [u32; 9] = [
    0x187cfd47, 0x010460b6, 0x1c72a34f, 0x02d522d0, 0x1585d978, 0x02db40c0, 0x00a6e141, 0x0e5c2634,
    0x0030644e,
];
/// 2p in 29-bit limbs.
pub const P2: [u32; 9] = [
    0x10f9fa8e, 0x0208c16d, 0x18e5469e, 0x05aa45a1, 0x0b0bb2f0, 0x05b68181, 0x014dc282, 0x1cb84c68,
    0x0060c89c,
];
/// -p^-1 mod 2^29.
pub const MU: u32 = 0x04866389;
/// R mod p = 2^261 mod p, the Montgomery form of 1.
pub const ONE: [u32; 9] = [
    0x157ccc21, 0x141c2758, 0x185230d3, 0x014c0419, 0x0aa36fb9, 0x1d4240ce, 0x11d54c07, 0x052ac7a8,
    0x000dc836,
];
/// 2^266 mod p: `mont_mul(a * 2^256, TO) = a * 2^261` converts arkworks'
/// Montgomery form to this one.
pub const TO: [u32; 9] = [
    0x13349ca1, 0x1a5d84a8, 0x0a3e5cac, 0x100249e0, 0x12b951e8, 0x0e92d304, 0x14cb95b3, 0x041b9d3d,
    0x00058003,
];
/// 2^256 mod p: `mont_mul(a * 2^261, FROM) = a * 2^256` converts back.
pub const FROM: [u32; 9] = [
    0x058f0d9d, 0x1aea1c6e, 0x11c2cf74, 0x11d651eb, 0x1462c0a7, 0x11b7bc3c, 0x1cbd99ba, 0x183340fb,
    0x000e0a77,
];

/// The BN254 base-field preset of [`Prime29`].
#[derive(Clone, Copy, Debug)]
pub struct Bn254Fq;

/// BN254 Fq element (G1 coordinates).
pub type U29x9 = U29<9, Bn254Fq>;
/// BN254 Fq2 element (G2 coordinates).
pub type Fq2Simd9 = Fq2Simd<9, Bn254Fq>;

impl Prime29<9> for Bn254Fq {
    type Fq = Fq;
    type Fq2 = Fq2;
    const P: [u32; 9] = P;
    const P2: [u32; 9] = P2;
    const ONE: [u32; 9] = ONE;
    const TO: [u32; 9] = TO;
    const FROM: [u32; 9] = FROM;
    #[cfg(feature = "wasm-simd-selftest")]
    const SQUARE_RELAXED: bool = true;

    #[inline(always)]
    fn mont_mul(a: &[u32; 9], b: &[u32; 9]) -> [u32; 9] {
        mont_mul(a, b)
    }
    #[inline(always)]
    fn mont_sqr(a: &[u32; 9]) -> [u32; 9] {
        mont_sqr(a)
    }
    #[cfg(target_arch = "wasm32")]
    #[inline(always)]
    fn mul4(
        a: &[core::arch::wasm32::v128; 9],
        b: &[core::arch::wasm32::v128; 9],
    ) -> [core::arch::wasm32::v128; 9] {
        crate::msm_simd::gen_u29::mul4(a, b)
    }
    #[cfg(target_arch = "wasm32")]
    #[inline(always)]
    fn sqr4(a: &[core::arch::wasm32::v128; 9]) -> [core::arch::wasm32::v128; 9] {
        crate::msm_simd::gen_u29::sqr4(a)
    }

    #[inline(always)]
    fn ark_limbs(x: &Fq) -> [u32; 9] {
        limbs_from_u64(&(x.0).0)
    }
    #[inline(always)]
    fn ark_from_limbs(limbs: &[u32; 9]) -> Fq {
        let raw = BigInt(limbs_to_u64::<9, 4>(limbs));
        debug_assert!(raw < <Fq as ark_ff::PrimeField>::MODULUS);
        Fq::new_unchecked(raw)
    }
    #[inline(always)]
    fn fq2(c0: Fq, c1: Fq) -> Fq2 {
        Fq2::new(c0, c1)
    }
    #[inline(always)]
    fn fq2_parts(x: &Fq2) -> [Fq; 2] {
        [x.c0, x.c1]
    }
}

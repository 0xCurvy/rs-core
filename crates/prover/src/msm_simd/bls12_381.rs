//! BLS12-381 Fq in fourteen 29-bit limbs (the representation documented in
//! `u29`): limb constants for
//! p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab,
//! derived and checked by `scripts/gen_simd_u29.py`, and the conversions to
//! arkworks (six 64-bit limbs, R = 2^384).

use ark_bls12_381::{Fq, Fq2};
use ark_ff::BigInt;

use crate::msm_simd::fq2::Fq2Simd;
pub use crate::msm_simd::gen_u29_bls::{mont_mul, mont_sqr};
pub use crate::msm_simd::u29::{MASK, W};
use crate::msm_simd::u29::{Prime29, U29, limbs_from_u64, limbs_to_u64};

/// p in 29-bit limbs.
pub const P: [u32; 14] = [
    0x1fffaaab, 0x0ff7ffff, 0x14ffffee, 0x17fffd62, 0x0f6241ea, 0x09507b58, 0x0afd9cc3, 0x109e70a2,
    0x1764774b, 0x121a5d66, 0x12c6e9ed, 0x12ffcd34, 0x00111ea3, 0x0000000d,
];
/// 2p in 29-bit limbs.
pub const P2: [u32; 14] = [
    0x1fff5556, 0x1fefffff, 0x09ffffdc, 0x0ffffac5, 0x1ec483d5, 0x12a0f6b0, 0x15fb3986, 0x013ce144,
    0x0ec8ee97, 0x0434bacd, 0x058dd3db, 0x05ff9a69, 0x00223d47, 0x0000001a,
];
/// -p^-1 mod 2^29.
pub const MU: u32 = 0x1ffcfffd;
/// R mod p = 2^406 mod p, the Montgomery form of 1.
pub const ONE: [u32; 14] = [
    0x03a9fb84, 0x0ba00690, 0x071288f1, 0x0f59bcc5, 0x126cb614, 0x0585bf36, 0x1b85ac3d, 0x1cf856fa,
    0x1891ecbd, 0x1a7eec05, 0x155a88f0, 0x0741ac6d, 0x1317c30f, 0x00000009,
];
/// 2^428 mod p: `mont_mul(a * 2^384, TO) = a * 2^406`.
pub const TO: [u32; 14] = [
    0x1fddebbd, 0x1a4f5474, 0x0291f399, 0x14d03b3c, 0x0f6cad2c, 0x1b4cabca, 0x1592827c, 0x021c6ac7,
    0x1ec52a84, 0x16fd5ec4, 0x0c960da6, 0x0fd2af6b, 0x13263591, 0x0000000b,
];
/// 2^384 mod p: `mont_mul(a * 2^406, FROM) = a * 2^384`.
pub const FROM: [u32; 14] = [
    0x0002fffd, 0x10480000, 0x0300009d, 0x08001788, 0x158baebf, 0x0c2ba9e3, 0x1d157d22, 0x0a6e0a4a,
    0x0d77ce58, 0x1d12b763, 0x1701c6a5, 0x1501c926, 0x1f65ec3f, 0x0000000a,
];

/// The BLS12-381 base-field preset of [`Prime29`].
#[derive(Clone, Copy, Debug)]
pub struct Bls12381Fq;

/// BLS12-381 Fq element (G1 coordinates).
pub type U29x14 = U29<14, Bls12381Fq>;
/// BLS12-381 Fq2 element (G2 coordinates).
pub type Fq2Simd14 = Fq2Simd<14, Bls12381Fq>;

impl Prime29<14> for Bls12381Fq {
    type Fq = Fq;
    type Fq2 = Fq2;
    const P: [u32; 14] = P;
    const P2: [u32; 14] = P2;
    const ONE: [u32; 14] = ONE;
    const TO: [u32; 14] = TO;
    const FROM: [u32; 14] = FROM;
    #[cfg(feature = "wasm-simd-selftest")]
    const SQUARE_RELAXED: bool = false;

    #[inline(always)]
    fn mont_mul(a: &[u32; 14], b: &[u32; 14]) -> [u32; 14] {
        mont_mul(a, b)
    }
    #[inline(always)]
    fn mont_sqr(a: &[u32; 14]) -> [u32; 14] {
        mont_sqr(a)
    }
    #[cfg(target_arch = "wasm32")]
    #[inline(always)]
    fn mul4(
        a: &[core::arch::wasm32::v128; 14],
        b: &[core::arch::wasm32::v128; 14],
    ) -> [core::arch::wasm32::v128; 14] {
        crate::msm_simd::gen_u29_bls::mul4(a, b)
    }
    #[cfg(target_arch = "wasm32")]
    #[inline(always)]
    fn sqr4(a: &[core::arch::wasm32::v128; 14]) -> [core::arch::wasm32::v128; 14] {
        crate::msm_simd::gen_u29_bls::sqr4(a)
    }

    #[inline(always)]
    fn ark_limbs(x: &Fq) -> [u32; 14] {
        limbs_from_u64(&(x.0).0)
    }
    #[inline(always)]
    fn ark_from_limbs(limbs: &[u32; 14]) -> Fq {
        let raw = BigInt(limbs_to_u64::<14, 6>(limbs));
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

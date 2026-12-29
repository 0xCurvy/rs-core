//! BLS12-381 Fr in nine 29-bit limbs: limb constants derived from
//! r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
//! by `scripts/gen_simd_u29.py`, and the conversions to arkworks.

use ark_bls12_381::Fr;
use ark_ff::BigInt;

#[cfg(target_arch = "wasm32")]
use super::fr29::V;
use super::fr29::{Fr29, from_u64x4, to_u64x4};
pub use super::gen_u29_bls::mont_mul;
pub use crate::simd_fft::fr29::{MASK, W};

/// r in 29-bit limbs.
pub const P: [u32; 9] = [
    0x00000001, 0x1ffffff8, 0x1f96ffbf, 0x1b4805ff, 0x1d80553b, 0x0c0404d0, 0x1520cce7, 0x0a6533af,
    0x0073eda7,
];
/// 2r in 29-bit limbs.
pub const P2: [u32; 9] = [
    0x00000002, 0x1ffffff0, 0x1f2dff7f, 0x16900bff, 0x1b00aa77, 0x180809a1, 0x0a4199ce, 0x14ca675f,
    0x00e7db4e,
];
/// -r^-1 mod 2^29.
pub const MU: u32 = 0x1fffffff;
/// 2^266 mod r: mont_mul(x * 2^256, TO) = x * 2^261.
pub const TO: [u32; 9] = [
    0x1ffff72b, 0x000046a7, 0x1f5f3540, 0x0ce3021c, 0x118f3661, 0x008176cb, 0x054e487c, 0x102e8190,
    0x001e092e,
];

/// The BLS12-381 scalar-field preset of [`Fr29`].
#[derive(Clone, Copy)]
pub struct Bls12381Fr;

impl Fr29 for Bls12381Fr {
    type Fr = Fr;
    const P: [u32; 9] = P;
    const P2: [u32; 9] = P2;
    const TO: [u32; 9] = TO;

    #[inline(always)]
    fn mont_mul(a: &[u32; 9], b: &[u32; 9]) -> [u32; 9] {
        mont_mul(a, b)
    }
    #[cfg(target_arch = "wasm32")]
    #[inline(always)]
    fn mul4(a: &V, b: &V) -> V {
        super::gen_u29_bls::mul4(a, b)
    }
    #[inline(always)]
    fn raw_from_ark(x: &Fr) -> [u32; 9] {
        from_u64x4(&(x.0).0)
    }
    #[inline(always)]
    fn raw_to_ark_canonical(a: &[u32; 9]) -> Fr {
        Fr::new_unchecked(BigInt::new(to_u64x4(a)))
    }
}

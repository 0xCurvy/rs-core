//! BN254 Fr in nine 29-bit limbs: limb constants derived from
//! r = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
//! by `scripts/gen_simd_u29.py`, and the conversions to arkworks.

use ark_bn254::Fr;
use ark_ff::BigInt;

#[cfg(target_arch = "wasm32")]
use super::fr29::V;
use super::fr29::{Fr29, from_u64x4, to_u64x4};
pub use super::gen_u29::mont_mul;
pub use crate::simd_fft::fr29::{MASK, W};

/// r in 29-bit limbs.
pub const P: [u32; 9] = [
    0x10000001, 0x1f0fac9f, 0x0e5c2450, 0x07d090f3, 0x1585d283, 0x02db40c0, 0x00a6e141, 0x0e5c2634,
    0x0030644e,
];
/// 2r in 29-bit limbs.
pub const P2: [u32; 9] = [
    0x00000002, 0x1e1f593f, 0x1cb848a1, 0x0fa121e6, 0x0b0ba506, 0x05b68181, 0x014dc282, 0x1cb84c68,
    0x0060c89c,
];
/// -r^-1 mod 2^29.
pub const MU: u32 = 0x0fffffff;
/// 2^266 mod r: mont_mul(x * 2^256, TO) = x * 2^261.
pub const TO: [u32; 9] = [
    0x0fffead7, 0x1d5444f4, 0x04438aa5, 0x03b4d096, 0x134c84da, 0x0e92d304, 0x14cb95b3, 0x041b9d3d,
    0x00058003,
];

/// The BN254 scalar-field preset of [`Fr29`].
#[derive(Clone, Copy)]
pub struct Bn254Fr;

impl Fr29 for Bn254Fr {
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
        super::gen_u29::mul4(a, b)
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

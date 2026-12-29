//! A scalar field Fr in nine 29-bit limbs (same algorithm and bounds as
//! `msm_simd::u29` for n = 9; both curves' scalar fields are below 2^255, so
//! R = 2^261 > 4r and every bound carries over). [`Fr29`] is implemented by
//! `bn254` and `bls12_381`, with constants derived by
//! `scripts/gen_simd_u29.py`.
//!
//! Data trick: an arkworks Fr stores x * 2^256 mod r. Reinterpreting that
//! integer in 29-bit limbs and multiplying it by a constant held in *this*
//! representation (c * 2^261) with the 2^-261 Montgomery multiply gives
//! (x * c) * 2^256 mod r, i.e. again arkworks' Montgomery form. So FFT data
//! never needs a conversion multiply: only the limb repacking, plus a final
//! conditional subtraction (values are kept below 2r).

use ark_ff::PrimeField;

pub const W: u32 = 29;
pub const MASK: u32 = (1 << W) - 1;
const MASK64: u64 = MASK as u64;

/// A 4-lane vector of limbs: limb `i` of four elements in its u32 lanes.
#[cfg(target_arch = "wasm32")]
pub type V = [core::arch::wasm32::v128; 9];

/// A scalar field with nine-limb Montgomery kernels.
pub trait Fr29: 'static + Copy + Send + Sync {
    /// The arkworks scalar field.
    type Fr: PrimeField;
    /// r in 29-bit limbs.
    const P: [u32; 9];
    /// 2r in 29-bit limbs.
    const P2: [u32; 9];
    /// 2^266 mod r: `mont_mul(x * 2^256, TO) = x * 2^261`.
    const TO: [u32; 9];

    fn mont_mul(a: &[u32; 9], b: &[u32; 9]) -> [u32; 9];
    #[cfg(target_arch = "wasm32")]
    fn mul4(a: &V, b: &V) -> V;

    /// arkworks Fr -> raw limbs of its Montgomery integer (x * 2^256).
    fn raw_from_ark(x: &Self::Fr) -> [u32; 9];
    /// Raw limbs (value < r) -> arkworks Fr.
    fn raw_to_ark_canonical(a: &[u32; 9]) -> Self::Fr;

    /// Raw limbs (value < 2r) -> arkworks Fr.
    #[inline(always)]
    fn raw_to_ark(a: &[u32; 9]) -> Self::Fr {
        Self::raw_to_ark_canonical(&sub_if_geq(*a, &Self::P))
    }

    /// arkworks Fr -> this crate's Montgomery form (x * 2^261), for constants.
    #[inline(always)]
    fn const_from_ark(x: &Self::Fr) -> [u32; 9] {
        Self::mont_mul(&Self::raw_from_ark(x), &Self::TO)
    }
}

#[inline(always)]
pub fn sub_if_geq(a: [u32; 9], m: &[u32; 9]) -> [u32; 9] {
    let mut d = [0u32; 9];
    let mut borrow = 0i32;
    for i in 0..9 {
        let v = a[i] as i32 - m[i] as i32 + borrow;
        d[i] = (v as u32) & MASK;
        borrow = v >> W;
    }
    let keep = borrow as u32;
    let mut r = [0u32; 9];
    for i in 0..9 {
        r[i] = (a[i] & keep) | (d[i] & !keep);
    }
    r
}

#[inline(always)]
pub fn from_u64x4(l: &[u64; 4]) -> [u32; 9] {
    let mut r = [0u32; 9];
    for (i, limb) in r.iter_mut().enumerate() {
        let bit = 29 * i;
        let (word, shift) = (bit / 64, bit % 64);
        let mut v = l[word] >> shift;
        if shift > 35 && word + 1 < 4 {
            v |= l[word + 1] << (64 - shift);
        }
        *limb = (v & MASK64) as u32;
    }
    r
}

#[inline(always)]
pub fn to_u64x4(a: &[u32; 9]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, &limb) in a.iter().enumerate() {
        let bit = 29 * i;
        let (word, shift) = (bit / 64, bit % 64);
        out[word] |= (limb as u64) << shift;
        if shift > 35 && word + 1 < 4 {
            out[word + 1] |= (limb as u64) >> (64 - shift);
        }
    }
    out
}

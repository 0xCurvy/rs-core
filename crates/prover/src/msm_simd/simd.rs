//! The `n`x29 representation (`u29`), four elements at a time with simd128
//! (WASM only). `U29x4.0[i]` holds limb `i` of four independent elements in
//! its four u32 lanes ("limb-sliced"). One `i64x2.extmul_{low,high}_i32x4_u`
//! pair yields four 29x29 -> 58-bit products, so a 4-way multiplication
//! issues `2n^2` vector multiplies instead of `4n^2` scalar ones (324 instead
//! of 648 for n = 9). The accumulator bounds are exactly those of `u29` (per
//! lane), so every input `u29` accepts is accepted here, and results are
//! identical lane by lane.
//!
//! On arm64, V8 lowers extmul_low/high to UMULL/UMULL2, i64x2.add to ADD.2D
//! and the [0, 2, 4, 6] i32x4 shuffle to UZP1.

use core::arch::wasm32::*;
use core::marker::PhantomData;

use crate::msm_simd::u29::{MASK, Prime29, U29, W};

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct U29x4<const N: usize, M: Prime29<N>>(pub [v128; N], PhantomData<M>);

impl<const N: usize, M: Prime29<N>> U29x4<N, M> {
    #[inline(always)]
    pub fn new(limbs: [v128; N]) -> Self {
        U29x4(limbs, PhantomData)
    }

    /// Transpose four elements into limb-sliced form.
    #[inline(always)]
    pub fn pack(e: [&U29<N, M>; 4]) -> Self {
        let mut v = [u32x4_splat(0); N];
        for (i, limb) in v.iter_mut().enumerate() {
            *limb = u32x4(e[0].0[i], e[1].0[i], e[2].0[i], e[3].0[i]);
        }
        Self::new(v)
    }

    #[inline(always)]
    pub fn unpack(&self) -> [U29<N, M>; 4] {
        let mut out = [U29::<N, M>::new([0; N]); 4];
        for i in 0..N {
            let v = self.0[i];
            out[0].0[i] = u32x4_extract_lane::<0>(v);
            out[1].0[i] = u32x4_extract_lane::<1>(v);
            out[2].0[i] = u32x4_extract_lane::<2>(v);
            out[3].0[i] = u32x4_extract_lane::<3>(v);
        }
        out
    }

    /// Lane-wise `a + b`, weakly reduced.
    #[inline(always)]
    pub fn add(&self, b: &Self) -> Self {
        let mask = u32x4_splat(MASK);
        let mut s = [u32x4_splat(0); N];
        let mut carry = u32x4_splat(0);
        for i in 0..N {
            let v = u32x4_add(u32x4_add(self.0[i], b.0[i]), carry);
            s[i] = v128_and(v, mask);
            carry = u32x4_shr(v, W);
        }
        Self::new(sub_if_geq4(&s, &M::P2))
    }

    /// Lane-wise `a - b`, weakly reduced.
    #[inline(always)]
    pub fn sub(&self, b: &Self) -> Self {
        let mask = u32x4_splat(MASK);
        let mut d = [u32x4_splat(0); N];
        let mut borrow = i32x4_splat(0);
        for i in 0..N {
            let v = i32x4_add(i32x4_sub(self.0[i], b.0[i]), borrow);
            d[i] = v128_and(v, mask);
            borrow = i32x4_shr(v, W);
        }
        let mut carry = u32x4_splat(0);
        for i in 0..N {
            let v = u32x4_add(
                u32x4_add(d[i], v128_and(u32x4_splat(M::P2[i]), borrow)),
                carry,
            );
            d[i] = v128_and(v, mask);
            carry = u32x4_shr(v, W);
        }
        Self::new(d)
    }
}

/// `a - m` lane-wise where `a >= m`, else `a`; limbs normalized.
#[inline(always)]
fn sub_if_geq4<const N: usize>(a: &[v128; N], m: &[u32; N]) -> [v128; N] {
    let mask = u32x4_splat(MASK);
    let mut d = [u32x4_splat(0); N];
    let mut borrow = i32x4_splat(0);
    for i in 0..N {
        let v = i32x4_add(i32x4_sub(a[i], u32x4_splat(m[i])), borrow);
        d[i] = v128_and(v, mask);
        borrow = i32x4_shr(v, W);
    }
    // borrow lane = -1 where a < m: keep a there.
    let mut r = [u32x4_splat(0); N];
    for i in 0..N {
        r[i] = v128_bitselect(a[i], d[i], borrow);
    }
    r
}

//! Four-lane (simd128) vectors of a field representation, so the SIMD batch
//! application and reduction are written once for G1 (`U29`, one `U29x4`)
//! and G2 (`Fq2Simd`, a pair of `U29x4`: lane `l` of `c0` and of `c1` is one
//! Fq2 element), over any limb count and field preset. WASM only.

use core::arch::wasm32::*;

use crate::msm_simd::field::PocField;
use crate::msm_simd::fq2::Fq2Simd;
use crate::msm_simd::simd::U29x4;
use crate::msm_simd::u29::{Prime29, U29};

pub trait Lanes4: PocField {
    type V: Copy + Send + Sync;
    fn pack(e: &[Self; 4]) -> Self::V;
    fn unpack(v: &Self::V) -> [Self; 4];
    fn mul4(a: &Self::V, b: &Self::V) -> Self::V;
    fn sqr4(a: &Self::V) -> Self::V;
    fn add4(a: &Self::V, b: &Self::V) -> Self::V;
    fn sub4(a: &Self::V, b: &Self::V) -> Self::V;
    /// All-ones in lanes whose value is 0 (mod p).
    fn zero_lanes(v: &Self::V) -> v128;
    /// `a` in lanes where `mask` is all-ones, else `b`.
    fn select(a: &Self::V, b: &Self::V, mask: v128) -> Self::V;

    fn get(v: &Self::V, lane: usize) -> Self {
        Self::unpack(v)[lane]
    }
    fn set(v: &mut Self::V, lane: usize, e: &Self) {
        let mut all = Self::unpack(v);
        all[lane] = *e;
        *v = Self::pack(&all);
    }
}

// Out of line: inlining many ~700-instruction bodies into one kernel
// function measured much slower under V8 (register allocation). The only
// 4-lane Montgomery product of a field `M`: G1 (`U29`), `Fq2x4` and
// `Fq2Simd` all call it, so the module has one copy per field.
#[inline(never)]
pub(super) fn mul4_call<const N: usize, M: Prime29<N>>(
    a: &U29x4<N, M>,
    b: &U29x4<N, M>,
) -> U29x4<N, M> {
    U29x4::new(M::mul4(&a.0, &b.0))
}

#[inline(never)]
fn sqr4_call<const N: usize, M: Prime29<N>>(a: &U29x4<N, M>) -> U29x4<N, M> {
    U29x4::new(M::sqr4(&a.0))
}

fn zero_lanes_base<const N: usize, M: Prime29<N>>(v: &U29x4<N, M>) -> v128 {
    let (mut zero, mut is_p) = (u32x4_splat(!0), u32x4_splat(!0));
    for i in 0..N {
        zero = v128_and(zero, i32x4_eq(v.0[i], u32x4_splat(0)));
        is_p = v128_and(is_p, i32x4_eq(v.0[i], u32x4_splat(M::P[i])));
    }
    v128_or(zero, is_p)
}

fn select_base<const N: usize, M: Prime29<N>>(
    a: &U29x4<N, M>,
    b: &U29x4<N, M>,
    mask: v128,
) -> U29x4<N, M> {
    U29x4::new(core::array::from_fn(|i| {
        v128_bitselect(a.0[i], b.0[i], mask)
    }))
}

impl<const N: usize, M: Prime29<N>> Lanes4 for U29<N, M> {
    type V = U29x4<N, M>;
    #[inline(always)]
    fn pack(e: &[Self; 4]) -> U29x4<N, M> {
        U29x4::pack([&e[0], &e[1], &e[2], &e[3]])
    }
    #[inline(always)]
    fn unpack(v: &U29x4<N, M>) -> [Self; 4] {
        v.unpack()
    }
    #[inline(always)]
    fn mul4(a: &U29x4<N, M>, b: &U29x4<N, M>) -> U29x4<N, M> {
        mul4_call(a, b)
    }
    #[inline(always)]
    fn sqr4(a: &U29x4<N, M>) -> U29x4<N, M> {
        sqr4_call(a)
    }
    #[inline(always)]
    fn add4(a: &U29x4<N, M>, b: &U29x4<N, M>) -> U29x4<N, M> {
        a.add(b)
    }
    #[inline(always)]
    fn sub4(a: &U29x4<N, M>, b: &U29x4<N, M>) -> U29x4<N, M> {
        a.sub(b)
    }
    fn zero_lanes(v: &U29x4<N, M>) -> v128 {
        zero_lanes_base(v)
    }
    fn select(a: &U29x4<N, M>, b: &U29x4<N, M>, mask: v128) -> U29x4<N, M> {
        select_base(a, b, mask)
    }
}

/// Four Fq2 elements: lane `l` of `c0` and `c1`.
#[derive(Clone, Copy)]
pub struct Fq2x4<const N: usize, M: Prime29<N>> {
    pub c0: U29x4<N, M>,
    pub c1: U29x4<N, M>,
}

impl<const N: usize, M: Prime29<N>> Lanes4 for Fq2Simd<N, M> {
    type V = Fq2x4<N, M>;
    #[inline(always)]
    fn pack(e: &[Self; 4]) -> Fq2x4<N, M> {
        Fq2x4 {
            c0: U29x4::pack([&e[0].0, &e[1].0, &e[2].0, &e[3].0]),
            c1: U29x4::pack([&e[0].1, &e[1].1, &e[2].1, &e[3].1]),
        }
    }
    #[inline(always)]
    fn unpack(v: &Fq2x4<N, M>) -> [Self; 4] {
        let (c0, c1) = (v.c0.unpack(), v.c1.unpack());
        core::array::from_fn(|l| Fq2Simd(c0[l], c1[l]))
    }
    /// Karatsuba: three 4-lane base multiplications for four Fq2 products.
    #[inline(always)]
    fn mul4(a: &Fq2x4<N, M>, b: &Fq2x4<N, M>) -> Fq2x4<N, M> {
        let v0 = mul4_call(&a.c0, &b.c0);
        let v1 = mul4_call(&a.c1, &b.c1);
        let sa = a.c0.add(&a.c1);
        let sb = b.c0.add(&b.c1);
        let v2 = mul4_call(&sa, &sb);
        Fq2x4 {
            c0: v0.sub(&v1),
            c1: v2.sub(&v0).sub(&v1),
        }
    }
    /// Complex squaring: (a0 + a1)(a0 - a1), 2 a0 a1.
    #[inline(always)]
    fn sqr4(a: &Fq2x4<N, M>) -> Fq2x4<N, M> {
        let s = a.c0.add(&a.c1);
        let d = a.c0.sub(&a.c1);
        let t = a.c0.add(&a.c0);
        Fq2x4 {
            c0: mul4_call(&s, &d),
            c1: mul4_call(&t, &a.c1),
        }
    }
    #[inline(always)]
    fn add4(a: &Fq2x4<N, M>, b: &Fq2x4<N, M>) -> Fq2x4<N, M> {
        Fq2x4 {
            c0: a.c0.add(&b.c0),
            c1: a.c1.add(&b.c1),
        }
    }
    #[inline(always)]
    fn sub4(a: &Fq2x4<N, M>, b: &Fq2x4<N, M>) -> Fq2x4<N, M> {
        Fq2x4 {
            c0: a.c0.sub(&b.c0),
            c1: a.c1.sub(&b.c1),
        }
    }
    fn zero_lanes(v: &Fq2x4<N, M>) -> v128 {
        v128_and(zero_lanes_base(&v.c0), zero_lanes_base(&v.c1))
    }
    fn select(a: &Fq2x4<N, M>, b: &Fq2x4<N, M>, mask: v128) -> Fq2x4<N, M> {
        Fq2x4 {
            c0: select_base(&a.c0, &b.c0, mask),
            c1: select_base(&a.c1, &b.c1, mask),
        }
    }
}

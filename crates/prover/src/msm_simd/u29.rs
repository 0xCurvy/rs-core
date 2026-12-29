//! Unsaturated 29-bit-limb Montgomery arithmetic with lazy carries, in the
//! style of Gregor Mitschabaude's ZPrize WASM MSM (github.com/mitschabaude/montgomery).
//! [`U29`] is generic over the limb count `n` and the field ([`Prime29`]):
//! BN254 Fq uses nine limbs (`bn254`), BLS12-381 Fq fourteen
//! (`bls12_381`).
//!
//! # Choosing the limb count and width
//!
//! Interleaved (operand-scanning) Montgomery multiplication adds, per outer
//! iteration, one `a_i * b_j` and one `q_i * p_j` product to each of the n
//! column accumulators, then shifts the columns down by one limb and carries
//! only the lowest column. A column therefore collects at most `2n` products
//! (`n` from `a * b`, `n` from `q * p`) plus one incoming carry of at most
//! `2^(64 - w)` before it is retired. With limbs below `2^w` every product is
//! below `2^(2w)`, so u64 columns never overflow if
//! `2n * 2^(2w) + 2^(64 - w) <= 2^64`. The radix `R = 2^(nw)` must exceed 4p
//! for the `[0, 2p)` invariant below, so `nw >= bits(p) + 2`.
//!
//! BN254 (p < 2^254, `nw >= 256`):
//!
//! | w | n = ceil(256 / w) | 2n * 2^(2w) | products (2n^2) | fits u64 |
//! |---|---|---|---|---|
//! | 32 | 8 | 2^68 | 128 | no: needs per-product carries |
//! | 30 | 9 | 2^64.17 | 162 | no: needs a mid-loop carry |
//! | **29** | **9** | **2^62.17** | **162** | **yes, with 1.8 bits to spare** |
//! | 28 | 10 | 2^60.32 | 200 | yes, but 23% more products |
//! | 26 | 10 | 2^56.32 | 200 | yes, but 23% more products |
//!
//! BLS12-381 (p < 2^381, `nw >= 383`):
//!
//! | w | n = ceil(383 / w) | 2n * 2^(2w) | products (2n^2) | fits u64 |
//! |---|---|---|---|---|
//! | 32 | 12 | 2^68.58 | 288 | no: needs per-product carries |
//! | 30 | 13 | 2^64.70 | 338 | no: needs a mid-loop carry |
//! | **29** | **14** | **2^62.81** | **392** | **yes, with 1.2 bits to spare** |
//! | 28 | 14 | 2^60.81 | 392 | yes, with no fewer products |
//! | 27 | 15 | 2^58.91 | 450 | yes, but 15% more products |
//!
//! 29-bit limbs are the widest with no carries inside the loop, and 9x29 and
//! 14x29 are the fewest products at that width.
//!
//! # Invariants and lazy reduction
//!
//! R = 2^(29n). Stored values are *weakly reduced*: value `< 2p`, limbs
//! `< 2^29`. `mont_mul`/`mont_sqr` return `(a*b + Q*p) / R < a*b/R + p`,
//! which is `< 2p` whenever `a*b < p*R`; that holds for any inputs below
//! `sqrt(p*R)`, whose largest power of two is 2^257 (about 10.6p) for BN254
//! and 2^393 (about 5,000p) for BLS12-381, so sums of a few weakly reduced
//! values may be multiplied unreduced.
//!
//! Inputs may also carry unnormalized limbs up to `2^30 - 1` (for example a
//! limb-wise sum of two normalized values, without carry propagation) as long
//! as the value stays below that bound:
//! - n = 9, both operands: a column is at most `9 * 2^60 + 9 * 2^58 + 2^35
//!   < 2^63.5` for multiplication, and for squaring at most
//!   `2 * 4 * 2^60 + 2^60 + 9 * 2^58 + 2^35 < 2^63.5`;
//! - n = 14, one operand of a multiplication (the other normalized): at most
//!   `14 * 2^59 + 14 * 2^58 + 2^35 < 2^63.4`. With both operands unnormalized,
//!   or in a squaring, a column reaches `14 * 2^60 + 14 * 2^58 > 2^64`: n = 14
//!   inputs of those products must have limbs `< 2^29`.
//!
//! The differential tests (`wasm-simd-selftest` builds) exercise both
//! relaxations; `Prime29::SQUARE_RELAXED` says whether squaring has one.
//!
//! Squaring computes each cross product once and doubles the column (n(n-1)/2
//! products instead of n^2), then reduces separately (n^2 more).

use core::marker::PhantomData;

use ark_ff::{Field, PrimeField};

use crate::msm_simd::field::PocField;

pub const W: u32 = 29;
pub const MASK: u32 = (1 << W) - 1;
const MASK64: u64 = MASK as u64;

/// A prime field in `N` unsaturated 29-bit limbs: its limb constants, the
/// unrolled Montgomery kernels generated for its modulus
/// (`scripts/gen_simd_u29.py`) and the conversions to arkworks.
pub trait Prime29<const N: usize>: 'static + Copy + Send + Sync + core::fmt::Debug {
    /// The arkworks base field.
    type Fq: PrimeField;
    /// The quadratic extension `Fq[u] / (u^2 + 1)` of G2's coordinates.
    type Fq2: Field<BasePrimeField = Self::Fq>;
    /// p in 29-bit limbs.
    const P: [u32; N];
    /// 2p in 29-bit limbs.
    const P2: [u32; N];
    /// R mod p = 2^(29N) mod p, the Montgomery form of 1.
    const ONE: [u32; N];
    /// `mont_mul(a * 2^(64L), TO) = a * 2^(29N)` for arkworks' Montgomery
    /// form `a * 2^(64L)` (`L` 64-bit limbs).
    const TO: [u32; N];
    /// `mont_mul(a * 2^(29N), FROM) = a * 2^(64L)`.
    const FROM: [u32; N];
    /// Whether `mont_sqr` accepts limbs up to `2^30 - 1` (see the module
    /// docs); the self-test only squares unnormalized values then.
    #[cfg(feature = "wasm-simd-selftest")]
    const SQUARE_RELAXED: bool;

    fn mont_mul(a: &[u32; N], b: &[u32; N]) -> [u32; N];
    fn mont_sqr(a: &[u32; N]) -> [u32; N];
    #[cfg(target_arch = "wasm32")]
    fn mul4(
        a: &[core::arch::wasm32::v128; N],
        b: &[core::arch::wasm32::v128; N],
    ) -> [core::arch::wasm32::v128; N];
    #[cfg(target_arch = "wasm32")]
    fn sqr4(a: &[core::arch::wasm32::v128; N]) -> [core::arch::wasm32::v128; N];

    /// The limbs of arkworks' Montgomery integer of `x` (`x * 2^(64L) mod p`).
    fn ark_limbs(x: &Self::Fq) -> [u32; N];
    /// An arkworks element from the limbs of its Montgomery integer, which
    /// must be below p.
    fn ark_from_limbs(limbs: &[u32; N]) -> Self::Fq;
    fn fq2(c0: Self::Fq, c1: Self::Fq) -> Self::Fq2;
    fn fq2_parts(x: &Self::Fq2) -> [Self::Fq; 2];
}

/// A weakly reduced element of `M`'s field in Montgomery form (see the
/// module docs).
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
pub struct U29<const N: usize, M: Prime29<N>>(pub [u32; N], PhantomData<M>);

impl<const N: usize, M: Prime29<N>> U29<N, M> {
    #[inline(always)]
    pub fn new(limbs: [u32; N]) -> Self {
        U29(limbs, PhantomData)
    }

    /// The canonical (`< p`) limbs of this weakly reduced value.
    #[inline(always)]
    pub fn canonical(&self) -> [u32; N] {
        sub_if_geq(self.0, &M::P)
    }
}

/// `a - m` if `a >= m`, else `a` (branchless); limbs normalized.
#[inline(always)]
pub fn sub_if_geq<const N: usize>(a: [u32; N], m: &[u32; N]) -> [u32; N] {
    let mut d = [0u32; N];
    let mut borrow = 0i32;
    for i in 0..N {
        let v = a[i] as i32 - m[i] as i32 + borrow;
        d[i] = (v as u32) & MASK;
        borrow = v >> W;
    }
    // borrow is -1 when a < m: keep a.
    let keep = borrow as u32;
    let mut r = [0u32; N];
    for i in 0..N {
        r[i] = (a[i] & keep) | (d[i] & !keep);
    }
    r
}

/// `L` little-endian 64-bit words to `N` 29-bit limbs (the value must be
/// below `2^(29N)`).
#[inline(always)]
pub fn limbs_from_u64<const N: usize, const L: usize>(l: &[u64; L]) -> [u32; N] {
    let mut r = [0u32; N];
    for (i, limb) in r.iter_mut().enumerate() {
        let bit = 29 * i;
        let (word, shift) = (bit / 64, bit % 64);
        let mut v = l[word] >> shift;
        if shift > 35 && word + 1 < L {
            v |= l[word + 1] << (64 - shift);
        }
        *limb = (v & MASK64) as u32;
    }
    r
}

/// Normalized 29-bit limbs to `L` 64-bit words (the value must be below
/// `2^(64L)`).
#[inline(always)]
pub fn limbs_to_u64<const N: usize, const L: usize>(a: &[u32; N]) -> [u64; L] {
    let mut out = [0u64; L];
    for (i, &limb) in a.iter().enumerate() {
        let bit = 29 * i;
        let (word, shift) = (bit / 64, bit % 64);
        out[word] |= (limb as u64) << shift;
        if shift > 35 && word + 1 < L {
            out[word + 1] |= (limb as u64) >> (64 - shift);
        }
    }
    out
}

impl<const N: usize, M: Prime29<N>> PocField for U29<N, M> {
    type Ark = M::Fq;
    #[inline(always)]
    fn zero() -> Self {
        Self::new([0; N])
    }
    #[inline(always)]
    fn one() -> Self {
        Self::new(M::ONE)
    }
    #[inline(always)]
    fn from_ark(x: &M::Fq) -> Self {
        Self::new(M::mont_mul(&M::ark_limbs(x), &M::TO))
    }
    #[inline(always)]
    fn to_ark(&self) -> M::Fq {
        M::ark_from_limbs(&sub_if_geq(M::mont_mul(&self.0, &M::FROM), &M::P))
    }
    #[inline(always)]
    fn add(&self, rhs: &Self) -> Self {
        // < 4p, limbs below 2^30 + 1 before the carry pass: u32 is enough.
        let mut s = [0u32; N];
        let mut carry = 0u32;
        for i in 0..N {
            let v = self.0[i] + rhs.0[i] + carry;
            s[i] = v & MASK;
            carry = v >> W;
        }
        Self::new(sub_if_geq(s, &M::P2))
    }
    #[inline(always)]
    fn sub(&self, rhs: &Self) -> Self {
        let mut d = [0u32; N];
        let mut borrow = 0i32;
        for i in 0..N {
            let v = self.0[i] as i32 - rhs.0[i] as i32 + borrow;
            d[i] = (v as u32) & MASK;
            borrow = v >> W;
        }
        // On borrow, add 2p modulo 2^(29N) (the top carry is dropped by the mask).
        let mask = borrow as u32;
        let mut carry = 0u32;
        for i in 0..N {
            let v = d[i] + (M::P2[i] & mask) + carry;
            d[i] = v & MASK;
            carry = v >> W;
        }
        Self::new(d)
    }
    #[inline(always)]
    fn double(&self) -> Self {
        self.add(self)
    }
    #[inline(always)]
    fn neg(&self) -> Self {
        Self::zero().sub(self)
    }
    #[inline(always)]
    fn mul(&self, rhs: &Self) -> Self {
        Self::new(M::mont_mul(&self.0, &rhs.0))
    }
    #[inline(always)]
    fn square(&self) -> Self {
        Self::new(M::mont_sqr(&self.0))
    }
    #[inline(always)]
    fn is_zero(&self) -> bool {
        self.canonical() == [0; N]
    }
    #[inline(always)]
    fn equals(&self, rhs: &Self) -> bool {
        self.canonical() == rhs.canonical()
    }
}

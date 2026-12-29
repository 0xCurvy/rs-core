//! The ML-KEM-1024 fast scan filter: K-PKE.Decrypt (FIPS 203 Algorithm 15)
//! followed by `G`. For every ciphertext that passes the FIPS 203 re-encryption
//! check, the result equals the shared secret ML-KEM.Decaps returns.
//!
//! The arithmetic is ported from RustCrypto `ml-kem` 0.3.7 onto
//! `module-lattice`'s Montgomery kernels. It has no branch, memory access or
//! division that depends on the key or the ciphertext: reductions are
//! Barrett and Montgomery with lane-width multiplies, `Compress` multiplies and
//! shifts, and `ByteDecode` masks.
//!
//! Running K-PKE.Decrypt on its own is not a FIPS 203 algorithm.

use hybrid_array::Array;
use hybrid_array::typenum::{U1, U5, U11, U12, U256};
use module_lattice::montgomery::{self, Lane, MontgomeryField, Params, Zetas};
use module_lattice::{EncodedPolynomial, Field, byte_decode, byte_encode};
use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

use super::KEM_CIPHERTEXT_LEN;

module_lattice::define_field!(
    MlKemField,
    u16,
    u32,
    u64,
    3329,
    "The ML-KEM field, q = 3329"
);

type Elem = module_lattice::Elem<MlKemField>;
type Poly = Array<Elem, U256>;

/// Length of the encoded K-PKE decryption key `ByteEncode_12(ŝ)` for k = 4.
pub(super) const DECRYPTION_KEY_LEN: usize = 4 * 384;

const RANK: usize = 4;
/// `d_u` and `d_v` for ML-KEM-1024.
const DU: usize = 11;
const DV: usize = 5;
const U_POLY_LEN: usize = 32 * DU;

impl MontgomeryField for MlKemField {
    type Lane = i16;

    const MONTGOMERY: Params<i16> = Params::<i16>::new(<Self as Field>::Q);

    fn reduce(a: i16) -> i16 {
        barrett_reduce(a)
    }
}

const Q: i16 = MlKemField::MONTGOMERY.q();
const R2: i16 = MlKemField::MONTGOMERY.r2();

/// FIPS 203 `zeta = 17`.
const ZETAS: Zetas<i16, 128> = Zetas::<i16, 128>::new(MlKemField::MONTGOMERY, 17);

/// `GAMMA[i] = zeta^(2 BitRev_7(i) + 1) mod q` (FIPS 203 Appendix A).
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const GAMMA: [u16; 128] = {
    const ZETA: u64 = 17;
    const QLL: u64 = 3329;
    const fn bitrev7(x: usize) -> usize {
        ((x >> 6) % 2)
            | (((x >> 5) % 2) << 1)
            | (((x >> 4) % 2) << 2)
            | (((x >> 3) % 2) << 3)
            | (((x >> 2) % 2) << 4)
            | (((x >> 1) % 2) << 5)
            | ((x % 2) << 6)
    }
    let mut pow = [0_u64; 128];
    let mut i = 0;
    let mut current = 1_u64;
    while i < 128 {
        pow[i] = current;
        i += 1;
        current = (current * ZETA) % QLL;
    }
    let mut gamma = [0_u16; 128];
    let mut i = 0;
    while i < 128 {
        let zeta_pow = pow[bitrev7(i)];
        gamma[i] = ((zeta_pow * zeta_pow * ZETA) % QLL) as u16;
        i += 1;
    }
    gamma
};

/// Maps `[0, q)` to `[-(q-1)/2, (q-1)/2]`.
#[allow(clippy::cast_possible_truncation, reason = "the value is below q")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const fn centered(x: i32) -> i16 {
    if x > (Q as i32 - 1) / 2 {
        (x - Q as i32) as i16
    } else {
        x as i16
    }
}

/// `GAMMA[i] * R^2 mod q`, centered.
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const GAMMAS_R2: [i16; 128] = {
    let r = MlKemField::MONTGOMERY.r_mod_q() as i32;
    let r2 = (r * r) % Q as i32;
    let mut out = [0; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = centered((GAMMA[i] as i32 * r2) % Q as i32);
        i += 1;
    }
    out
};

const GAMMAS_R2_QINV: [i16; 128] = {
    let mut out = [0; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = MlKemField::MONTGOMERY.qinv_multiple(GAMMAS_R2[i]);
        i += 1;
    }
    out
};

/// `a mod q` in `[-(q-1)/2, (q-1)/2]`, exact for every `i16`.
#[inline(always)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "V and the high half fit in i16"
)]
fn barrett_reduce(a: i16) -> i16 {
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const V: i16 = (((1 << 26) + Q as i32 / 2) / Q as i32) as i16;
    let t = (<i16 as Lane>::widening_mul(a, V) >> 16) as i16;
    let t = (t + (1 << 9)) >> 10;
    a.wrapping_sub(<i16 as Lane>::widening_mul(t, Q) as i16)
}

#[inline(always)]
fn mul(a: i32, b: i32) -> i32 {
    montgomery::wrapping_mul_u32(a.cast_unsigned(), b.cast_unsigned()).cast_signed()
}

/// FIPS 203 `Compress_d` for `x` in `[0, q)`: `round(2^d x / q) mod 2^d`,
/// with fixed-latency 32-bit multiplies and no division.
#[inline(always)]
#[allow(clippy::cast_possible_truncation, reason = "masked to d bits")]
fn compress<const D: usize>(x: u16) -> u16 {
    const DIV_SHIFT: usize = 34;
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const DIV_MUL: u32 = ((1_u64 << DIV_SHIFT) / 3329) as u32;
    const Q_HALF: u32 = 1665;
    let a = (u32::from(x) << D) + Q_HALF;
    let mut t = montgomery::wrapping_mul_u32(a & 0x1ff, DIV_MUL);
    t = (t >> 9) + montgomery::wrapping_mul_u32((a >> 9) & 0x1ff, DIV_MUL);
    t = (t >> 9) + montgomery::wrapping_mul_u32(a >> 18, DIV_MUL);
    ((t >> (DIV_SHIFT - 18)) as u16) & ((1 << D) - 1)
}

/// FIPS 203 `Decompress_d`: `round(q y / 2^d)`.
#[inline(always)]
#[allow(clippy::cast_possible_truncation, reason = "below q")]
fn decompress<const D: usize>(y: u16) -> u16 {
    ((montgomery::wrapping_mul_u32(u32::from(y), 3329) + (1 << (D - 1))) >> D) as u16
}

/// One coefficient-pair operand of the base-case multiply (FIPS 203
/// Algorithms 11 and 12), as `b0 * R`, `b1 * R` and `b1 * gamma * R`.
struct PreparedNtt {
    b0: [i16; 128],
    b1: [i16; 128],
    b1_gamma: [i16; 128],
}

impl PreparedNtt {
    fn new(b: &Poly) -> Self {
        const R2_QINV: i16 = MlKemField::MONTGOMERY.qinv_multiple(R2);
        let mut out = Self {
            b0: [0; 128],
            b1: [0; 128],
            b1_gamma: [0; 128],
        };
        for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
            let (b0, b1) = (montgomery::signed(pair[0]), montgomery::signed(pair[1]));
            out.b0[i] = montgomery::fqmul::<MlKemField>(b0, R2, R2_QINV);
            out.b1[i] = montgomery::fqmul::<MlKemField>(b1, R2, R2_QINV);
            out.b1_gamma[i] = montgomery::fqmul::<MlKemField>(b1, GAMMAS_R2[i], GAMMAS_R2_QINV[i]);
        }
        out
    }
}

impl Zeroize for PreparedNtt {
    fn zeroize(&mut self) {
        self.b0.zeroize();
        self.b1.zeroize();
        self.b1_gamma.zeroize();
    }
}

/// `sum_i a[i] * b[i]` in the NTT domain, one Montgomery reduction per
/// coefficient. With four terms the `i32` sums stay below `8 q^2 < q 2^15`.
fn multiply_accumulate(a: &[Poly; RANK], b: &[PreparedNtt; RANK]) -> Poly {
    let mut c0 = Zeroizing::new([0_i32; 128]);
    let mut c1 = Zeroizing::new([0_i32; 128]);
    for (a, b) in a.iter().zip(b) {
        for (i, pair) in a.as_chunks::<2>().0.iter().enumerate() {
            let a0 = i32::from(pair[0].0);
            let a1 = i32::from(pair[1].0);
            c0[i] += mul(a0, i32::from(b.b0[i])) + mul(a1, i32::from(b.b1_gamma[i]));
            c1[i] += mul(a0, i32::from(b.b1[i])) + mul(a1, i32::from(b.b0[i]));
        }
    }
    let mut out = Zeroizing::new([0_i16; 256]);
    for (i, pair) in out.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        pair[0] = montgomery::montgomery_reduce::<MlKemField>(c0[i]);
        pair[1] = montgomery::montgomery_reduce::<MlKemField>(c1[i]);
    }
    montgomery::canonicalize::<MlKemField>(&out)
}

/// The K-PKE decryption key `ŝ`, prepared for the base-case multiply, and
/// `H(ek)`. Erased on drop.
pub(super) struct FastScanKey {
    s_hat: Box<[PreparedNtt; RANK]>,
    view_public_key_hash: [u8; 32],
}

impl FastScanKey {
    /// Reads `ŝ` from `ByteEncode_12(ŝ)`, the first 1536 bytes of an
    /// ML-KEM-1024 decapsulation key.
    pub(super) fn new(
        decryption_key: &[u8; DECRYPTION_KEY_LEN],
        view_public_key_hash: [u8; 32],
    ) -> Self {
        let s_hat = Box::new(core::array::from_fn(|i| {
            let encoded =
                <&EncodedPolynomial<U12>>::try_from(&decryption_key[384 * i..384 * (i + 1)])
                    .expect("384 bytes");
            let mut decoded: Poly = byte_decode::<MlKemField, U12>(encoded);
            let prepared = PreparedNtt::new(&decoded);
            decoded.zeroize();
            prepared
        }));
        Self {
            s_hat,
            view_public_key_hash,
        }
    }

    /// `G(K-PKE.Decrypt(ŝ, c) ‖ H(ek))[0..32]`.
    pub(super) fn candidate_shared_secret(
        &self,
        kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    ) -> Zeroizing<[u8; 32]> {
        let message = self.decrypt(kem_ciphertext);
        let mut hasher = Sha3_512::new();
        hasher.update(&message[..]);
        hasher.update(self.view_public_key_hash);
        let mut digest = hasher.finalize();
        let mut shared_secret = Zeroizing::new([0_u8; 32]);
        shared_secret.copy_from_slice(&digest[..32]);
        digest.zeroize();
        shared_secret
    }

    /// K-PKE.Decrypt: `m = ByteEncode_1(Compress_1(v - NTT^-1(ŝ^T ∘ NTT(u))))`.
    fn decrypt(&self, kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN]) -> Zeroizing<[u8; 32]> {
        let (c1, c2) = kem_ciphertext.split_at(RANK * U_POLY_LEN);
        let u_hat: [Poly; RANK] = core::array::from_fn(|i| {
            let encoded =
                <&EncodedPolynomial<U11>>::try_from(&c1[U_POLY_LEN * i..U_POLY_LEN * (i + 1)])
                    .expect("352 bytes");
            let mut u: Poly = byte_decode::<MlKemField, U11>(encoded);
            for x in u.iter_mut() {
                x.0 = decompress::<DU>(x.0);
            }
            montgomery::ntt(&u, &ZETAS)
        });
        let encoded_v = <&EncodedPolynomial<U5>>::try_from(c2).expect("160 bytes");
        let mut v: Poly = byte_decode::<MlKemField, U5>(encoded_v);
        for x in v.iter_mut() {
            x.0 = decompress::<DV>(x.0);
        }
        let mut s_t_u_hat = multiply_accumulate(&u_hat, &self.s_hat);
        let mut s_t_u = montgomery::ntt_inverse(&s_t_u_hat, &ZETAS);
        s_t_u_hat.zeroize();
        let mut w = montgomery::sub::<MlKemField>(&v, &s_t_u);
        for x in w.iter_mut() {
            x.0 = compress::<1>(x.0);
        }
        let mut message = byte_encode::<MlKemField, U1>(&w);
        let mut out = Zeroizing::new([0_u8; 32]);
        out.copy_from_slice(&message[..]);
        message.zeroize();
        s_t_u.zeroize();
        w.zeroize();
        out
    }
}

impl Drop for FastScanKey {
    fn drop(&mut self) {
        for prepared in self.s_hat.iter_mut() {
            prepared.zeroize();
        }
    }
}
